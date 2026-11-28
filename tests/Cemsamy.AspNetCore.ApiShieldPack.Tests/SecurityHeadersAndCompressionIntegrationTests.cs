using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Cemsamy.AspNetCore.ApiShieldPack.Tests;

public sealed class SecurityHeadersAndCompressionIntegrationTests
{
    [Fact]
    public async Task Compression_DisablesHttpsByDefault_CompressesHttp_AndCompressesHttpsWhenOptedIn()
    {
        var payload = new string('a', 2048);

        using var defaultHost = await CreateHostAsync(
            Environments.Production,
            configureOptions: o => o.Cors.AllowedOrigins.Add("https://app.example.com"),
            configureEndpoints: endpoints => endpoints.MapGet("/data", () => Results.Text(payload, "text/plain")));

        var defaultClient = defaultHost.GetTestClient();

        using var httpsRequest = new HttpRequestMessage(HttpMethod.Get, "https://localhost/data");
        httpsRequest.Headers.TryAddWithoutValidation("Accept-Encoding", "br, gzip");
        using var httpsResponse = await defaultClient.SendAsync(httpsRequest);
        Assert.Equal(HttpStatusCode.OK, httpsResponse.StatusCode);
        Assert.False(httpsResponse.Content.Headers.Contains("Content-Encoding"));

        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, "http://localhost/data");
        httpRequest.Headers.TryAddWithoutValidation("Accept-Encoding", "br");
        using var httpResponse = await defaultClient.SendAsync(httpRequest);
        Assert.Equal(HttpStatusCode.OK, httpResponse.StatusCode);
        Assert.Contains("br", httpResponse.Content.Headers.ContentEncoding);

        using var optInHost = await CreateHostAsync(
            Environments.Production,
            configureOptions: o =>
            {
                o.Cors.AllowedOrigins.Add("https://app.example.com");
                o.Compression.EnableForHttps = true;
            },
            configureEndpoints: endpoints => endpoints.MapGet("/data", () => Results.Text(payload, "text/plain")));

        var optInClient = optInHost.GetTestClient();
        using var optInRequest = new HttpRequestMessage(HttpMethod.Get, "https://localhost/data");
        optInRequest.Headers.TryAddWithoutValidation("Accept-Encoding", "br");
        using var optInResponse = await optInClient.SendAsync(optInRequest);
        Assert.Equal(HttpStatusCode.OK, optInResponse.StatusCode);
        Assert.Contains("br", optInResponse.Content.Headers.ContentEncoding);
    }

    [Fact]
    public async Task SecurityHeaders_PreserveEndpointCacheControl_AndApplyHardenedHeaders()
    {
        using var host = await CreateHostAsync(
            Environments.Production,
            configureOptions: o => o.Cors.AllowedOrigins.Add("https://app.example.com"),
            configureEndpoints: endpoints =>
            {
                endpoints.MapGet("/default-cache", (HttpContext ctx) =>
                {
                    ctx.Response.Headers["X-Powered-By"] = "ASP.NET";
                    return Results.Ok(new { ok = true });
                });
                endpoints.MapGet("/public-cache", (HttpContext ctx) =>
                {
                    ctx.Response.Headers.CacheControl = "public, max-age=300";
                    return Results.Ok(new { ok = true });
                });
            });

        var client = host.GetTestClient();

        using var defaultResp = await client.GetAsync("https://localhost/default-cache");
        Assert.NotNull(defaultResp.Headers.CacheControl);
        Assert.True(defaultResp.Headers.CacheControl.NoStore);
        Assert.True(defaultResp.Headers.CacheControl.NoCache);
        Assert.True(defaultResp.Headers.CacheControl.MustRevalidate);
        Assert.Equal("0", GetHeader(defaultResp, "X-XSS-Protection"));
        Assert.Equal("same-origin", GetHeader(defaultResp, "Cross-Origin-Resource-Policy"));
        Assert.Equal("none", GetHeader(defaultResp, "X-Permitted-Cross-Domain-Policies"));
        Assert.Equal("nosniff", GetHeader(defaultResp, "X-Content-Type-Options"));
        Assert.Equal("DENY", GetHeader(defaultResp, "X-Frame-Options"));
        Assert.False(defaultResp.Headers.Contains("X-Powered-By"));

        using var customCacheResp = await client.GetAsync("https://localhost/public-cache");
        Assert.Equal("public, max-age=300", customCacheResp.Headers.CacheControl?.ToString());
    }

    [Fact]
    public async Task SecurityHeaders_AllowConfigurableAndOmittedCorp()
    {
        using var crossOriginHost = await CreateHostAsync(
            Environments.Development,
            configureOptions: o => o.SecurityHeaders.CrossOriginResourcePolicy = "cross-origin",
            configureEndpoints: endpoints => endpoints.MapGet("/ping", () => Results.Ok()));

        using var resp1 = await crossOriginHost.GetTestClient().GetAsync("/ping");
        Assert.Equal("cross-origin", GetHeader(resp1, "Cross-Origin-Resource-Policy"));

        using var omittedHost = await CreateHostAsync(
            Environments.Development,
            configureOptions: o => o.SecurityHeaders.CrossOriginResourcePolicy = null,
            configureEndpoints: endpoints => endpoints.MapGet("/ping", () => Results.Ok()));

        using var resp2 = await omittedHost.GetTestClient().GetAsync("/ping");
        Assert.False(resp2.Headers.Contains("Cross-Origin-Resource-Policy"));
    }

    [Theory]
    [InlineData("/swagger", true)]
    [InlineData("/swagger/index.html", true)]
    [InlineData("/SWAGGER/v1/swagger.json", true)]
    [InlineData("/swagger-other", false)]
    [InlineData("/scalar-api", false)]
    [InlineData("/api-docs-fake", false)]
    [InlineData("/hangfire-webhook", false)]
    public async Task Csp_EnforcesStrictSegmentBoundariesInDevelopment(string path, bool expectRelaxedToolCsp)
    {
        using var host = await CreateHostAsync(
            Environments.Development,
            configureOptions: _ => { },
            configureEndpoints: endpoints => endpoints.MapGet(path, () => Results.Ok()));

        using var resp = await host.GetTestClient().GetAsync(path);
        var csp = GetHeader(resp, "Content-Security-Policy");

        if (expectRelaxedToolCsp)
        {
            Assert.Contains("'unsafe-inline'", csp, StringComparison.Ordinal);
        }
        else
        {
            Assert.Equal("default-src 'none'; frame-ancestors 'none'", csp);
        }
    }

    [Fact]
    public async Task Csp_RemainsStrictForToolPathsOutsideDevelopment()
    {
        using var host = await CreateHostAsync(
            Environments.Production,
            configureOptions: o => o.Cors.AllowedOrigins.Add("https://app.example.com"),
            configureEndpoints: endpoints => endpoints.MapGet("/swagger", () => Results.Ok()));

        using var resp = await host.GetTestClient().GetAsync("https://localhost/swagger");
        Assert.Equal("default-src 'none'; frame-ancestors 'none'", GetHeader(resp, "Content-Security-Policy"));
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public async Task CorsPreflight204_CarriesSecurityHeaders_AndMaintainsDevProdParity(string envName)
    {
        using var host = await CreateHostAsync(
            envName,
            configureOptions: o => o.Cors.AllowedOrigins.Add("https://app.example.com"),
            configureEndpoints: endpoints => endpoints.MapGet("/items", () => Results.Ok()));

        var client = host.GetTestClient();

        using var preflight = new HttpRequestMessage(HttpMethod.Options, "https://localhost/items");
        preflight.Headers.Add("Origin", "https://app.example.com");
        preflight.Headers.Add("Access-Control-Request-Method", "GET");

        using var preflightResp = await client.SendAsync(preflight);
        Assert.Equal(HttpStatusCode.NoContent, preflightResp.StatusCode);
        Assert.Equal("https://app.example.com", GetHeader(preflightResp, "Access-Control-Allow-Origin"));
        Assert.Equal("600", GetHeader(preflightResp, "Access-Control-Max-Age"));
        Assert.False(preflightResp.Headers.Contains("Access-Control-Allow-Credentials"));
        Assert.Equal("nosniff", GetHeader(preflightResp, "X-Content-Type-Options"));
        Assert.Equal("DENY", GetHeader(preflightResp, "X-Frame-Options"));
        Assert.Equal("0", GetHeader(preflightResp, "X-XSS-Protection"));

        using var getReq = new HttpRequestMessage(HttpMethod.Get, "https://localhost/items");
        getReq.Headers.Add("Origin", "https://app.example.com");
        using var getResp = await client.SendAsync(getReq);
        var exposed = GetHeader(getResp, "Access-Control-Expose-Headers");
        Assert.Contains("X-Correlation-Id", exposed, StringComparison.Ordinal);
        Assert.Contains("X-Request-Id", exposed, StringComparison.Ordinal);
        Assert.Contains("X-Pagination", exposed, StringComparison.Ordinal);

        // Even in Development, disallowed origin is rejected when AllowedOrigins is configured
        using var disallowed = new HttpRequestMessage(HttpMethod.Get, "https://localhost/items");
        disallowed.Headers.Add("Origin", "https://evil.example.com");
        using var disallowedResp = await client.SendAsync(disallowed);
        Assert.False(disallowedResp.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Hsts_IsEmittedOnlyOutsideDevelopmentOverHttps()
    {
        using var prodHost = await CreateHostAsync(
            Environments.Production,
            configureOptions: o => o.Cors.AllowedOrigins.Add("https://app.example.com"),
            configureEndpoints: endpoints => endpoints.MapGet("/ping", () => Results.Ok()));

        var prodClient = prodHost.GetTestClient();
        using var prodHttps = await prodClient.GetAsync("https://api.example.com/ping");
        Assert.True(prodHttps.Headers.Contains("Strict-Transport-Security"));

        using var prodHttp = await prodClient.GetAsync("http://api.example.com/ping");
        Assert.False(prodHttp.Headers.Contains("Strict-Transport-Security"));

        using var devHost = await CreateHostAsync(
            Environments.Development,
            configureOptions: _ => { },
            configureEndpoints: endpoints => endpoints.MapGet("/ping", () => Results.Ok()));

        using var devHttps = await devHost.GetTestClient().GetAsync("https://api.example.com/ping");
        Assert.False(devHttps.Headers.Contains("Strict-Transport-Security"));
    }

    [Fact]
    public async Task ForwardedHeaders_UpdatesSchemeAndRemoteIp_WhenEnabledWithTrustedProxy()
    {
        using var host = await CreateHostAsync(
            Environments.Development,
            configureOptions: o =>
            {
                o.ForwardedHeaders.Enabled = true;
                o.ForwardedHeaders.TrustAllProxies = true;
            },
            configureEndpoints: endpoints => endpoints.MapGet("/who", (HttpContext ctx) =>
                Results.Ok(new
                {
                    scheme = ctx.Request.Scheme,
                    ip = ctx.Connection.RemoteIpAddress?.ToString()
                })));

        using var req = new HttpRequestMessage(HttpMethod.Get, "http://localhost/who");
        req.Headers.Add("X-Forwarded-Proto", "https");
        req.Headers.Add("X-Forwarded-For", "203.0.113.42");

        using var resp = await host.GetTestClient().SendAsync(req);
        var json = await resp.Content.ReadAsStringAsync();

        Assert.Contains("\"scheme\":\"https\"", json, StringComparison.Ordinal);
        Assert.Contains("\"ip\":\"203.0.113.42\"", json, StringComparison.Ordinal);
    }

    private static string GetHeader(HttpResponseMessage response, string name)
    {
        Assert.True(response.Headers.TryGetValues(name, out var values), $"Missing header '{name}'.");
        return string.Join(", ", values);
    }

    private static async Task<IHost> CreateHostAsync(
        string environmentName,
        Action<ApiShieldPackOptions> configureOptions,
        Action<Microsoft.AspNetCore.Routing.IEndpointRouteBuilder> configureEndpoints)
    {
        var host = new HostBuilder()
            .UseEnvironment(environmentName)
            .ConfigureAppConfiguration(cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>()))
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices((ctx, services) =>
                {
                    services.AddRouting();
                    services.AddApiShieldPack(ctx.Configuration, configureOptions);
                });
                webBuilder.Configure(app =>
                {
                    app.UseApiShieldPack();
                    app.UseRouting();
                    app.UseEndpoints(configureEndpoints);
                });
            })
            .Build();

        await host.StartAsync();
        return host;
    }
}
