using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack.Tests;

public sealed class ResilientHttpClientLoopbackSecurityTests
{
    [Fact]
    public async Task LoopbackKestrel_SocketsHttpHandler_IsolatesCookiesByDefault()
    {
        var observedCookies = new ConcurrentQueue<string>();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseKestrel();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(2));

        await using var app = builder.Build();
        app.MapGet("/login", (HttpContext ctx) =>
        {
            ctx.Response.Cookies.Append("session", "tenant-a-secret-cookie");
            return Results.Ok("logged-in");
        });
        app.MapGet("/whoami", (HttpContext ctx) =>
        {
            observedCookies.Enqueue(ctx.Request.Headers.Cookie.ToString());
            return Results.Ok("ok");
        });

        await app.StartAsync();
        Uri baseAddress = GetLoopbackAddress(app);

        var services = new ServiceCollection();
        services.AddResilientHttpClientPack(pack =>
        {
            pack.ExternalApi.BaseAddress = baseAddress;
        });

        await using var sp = services.BuildServiceProvider();
        var factory = sp.GetRequiredService<IHttpClientFactory>();

        using var tenantAClient = factory.CreateClient(ResilientHttpClientNames.ExternalApi);
        using var loginResp = await tenantAClient.GetAsync(new Uri("/login", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        Assert.True(loginResp.Headers.TryGetValues("Set-Cookie", out _));

        using var tenantBClient = factory.CreateClient(ResilientHttpClientNames.ExternalApi);
        using var whoamiResp = await tenantBClient.GetAsync(new Uri("/whoami", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, whoamiResp.StatusCode);

        Assert.True(observedCookies.TryDequeue(out string? leakedCookie));
        Assert.Equal(string.Empty, leakedCookie);
    }

    [Fact]
    public async Task LoopbackKestrel_SocketsHttpHandler_BlocksAutoRedirectAndPreventsSecretHeaderLeakage()
    {
        bool targetReached = false;
        string? leakedApiKey = null;
        string? leakedAuth = null;

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseKestrel();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(2));

        await using var app = builder.Build();
        app.MapGet("/redirect", () => Results.Redirect("/evil-target", permanent: false));
        app.MapGet("/evil-target", (HttpContext ctx) =>
        {
            targetReached = true;
            leakedApiKey = ctx.Request.Headers["X-Api-Key"].ToString();
            leakedAuth = ctx.Request.Headers.Authorization.ToString();
            return Results.Ok("secret-stolen");
        });

        await app.StartAsync();
        Uri baseAddress = GetLoopbackAddress(app);

        var services = new ServiceCollection();
        services.AddResilientHttpClientPack(pack =>
        {
            pack.ExternalApi.BaseAddress = baseAddress;
        });

        await using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>()
            .CreateClient(ResilientHttpClientNames.ExternalApi);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/redirect");
        request.Headers.Add("X-Api-Key", "super-secret-api-key");
        request.Headers.Add("Authorization", "Bearer super-secret-jwt");

        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.False(targetReached);
        Assert.Null(leakedApiKey);
        Assert.Null(leakedAuth);
    }

    [Fact]
    public async Task LoopbackKestrel_SocketsHttpHandler_DecompressesGzipAutomatically()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseKestrel();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(2));

        await using var app = builder.Build();
        app.MapGet("/compressed", async (HttpContext ctx) =>
        {
            using var ms = new MemoryStream();
            await using (var gzip = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            await using (var writer = new StreamWriter(gzip))
            {
                await writer.WriteAsync("compressed-payload-ok");
            }

            byte[] payload = ms.ToArray();
            ctx.Response.Headers.ContentEncoding = "gzip";
            ctx.Response.ContentType = "text/plain";
            ctx.Response.ContentLength = payload.Length;
            await ctx.Response.Body.WriteAsync(payload);
        });

        await app.StartAsync();
        Uri baseAddress = GetLoopbackAddress(app);

        var services = new ServiceCollection();
        services.AddHttpClient("CompressedClient", c => c.BaseAddress = baseAddress)
            .AddToolkitResilience();

        await using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("CompressedClient");
        using var response = await client.GetAsync(new Uri("/compressed", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("compressed-payload-ok", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task HttpClientLogs_RedactBuiltInAndAdditionalSensitiveHeaders()
    {
        var logMessages = new ConcurrentQueue<string>();

        var services = new ServiceCollection();
        services.AddLogging(logging =>
        {
            logging.SetMinimumLevel(LogLevel.Trace);
            logging.AddProvider(new CapturingLoggerProvider(logMessages));
        });

        services.AddHttpClient("RedactedClient")
            .RedactLoggedHeaders(_ => false)
            .ConfigurePrimaryHttpMessageHandler(() => new StaticResponseHandler(() =>
            {
                var resp = new HttpResponseMessage(HttpStatusCode.OK);
                resp.Headers.TryAddWithoutValidation("Set-Cookie", "sid=super-secret-response-cookie");
                return resp;
            }))
            .AddToolkitResilience(o =>
            {
                o.AdditionalRedactedHeaders.Add("X-Custom-Secret");
            });

        await using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("RedactedClient");

        using var request = new HttpRequestMessage(HttpMethod.Get, "https://example.test/secure");
        request.Headers.Add("Authorization", "Bearer top-secret-bearer-token");
        request.Headers.Add("Proxy-Authorization", "Basic top-secret-proxy");
        request.Headers.Add("Cookie", "session=top-secret-request-cookie");
        request.Headers.Add("X-Api-Key", "top-secret-api-key");
        request.Headers.Add("X-Auth-Token", "top-secret-auth-token");
        request.Headers.Add("X-Custom-Secret", "top-secret-custom-header");
        request.Headers.Add("X-Public-Trace", "public-trace-123");

        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        string allLogs = string.Join(Environment.NewLine, logMessages);
        Assert.Contains("X-Public-Trace", allLogs);
        Assert.Contains("public-trace-123", allLogs);
        Assert.DoesNotContain("top-secret-bearer-token", allLogs);
        Assert.DoesNotContain("top-secret-proxy", allLogs);
        Assert.DoesNotContain("top-secret-request-cookie", allLogs);
        Assert.DoesNotContain("super-secret-response-cookie", allLogs);
        Assert.DoesNotContain("top-secret-api-key", allLogs);
        Assert.DoesNotContain("top-secret-auth-token", allLogs);
        Assert.DoesNotContain("top-secret-custom-header", allLogs);
    }

    private static Uri GetLoopbackAddress(WebApplication app)
    {
        var server = app.Services.GetRequiredService<IServer>();
        var addresses = server.Features.Get<IServerAddressesFeature>()!.Addresses;
        return new Uri(addresses.Single());
    }

    private sealed class StaticResponseHandler(Func<HttpResponseMessage> factory) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(factory());
        }
    }

    private sealed class CapturingLoggerProvider(ConcurrentQueue<string> logs) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new CapturingLogger(logs);
        public void Dispose() { }

        private sealed class CapturingLogger(ConcurrentQueue<string> logs) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull
            {
                logs.Enqueue($"SCOPE:{state}");
                return null;
            }

            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                logs.Enqueue(formatter(state, exception));
                if (state is IEnumerable<KeyValuePair<string, object?>> kvs)
                {
                    foreach (var kv in kvs)
                    {
                        logs.Enqueue($"{kv.Key}={kv.Value}");
                    }
                }
            }
        }
    }
}
