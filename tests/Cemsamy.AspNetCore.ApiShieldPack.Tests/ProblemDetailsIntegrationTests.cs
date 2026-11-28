using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Cemsamy.AspNetCore.ApiShieldPack.Tests;

public sealed class ProblemDetailsIntegrationTests
{
    private const string W3CTraceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    private const string TraceParentHeader = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    private static ActivityListener CreateAspNetCoreActivityListener()
    {
        var listener = new ActivityListener
        {
            ShouldListenTo = static source => source.Name == "Microsoft.AspNetCore",
            Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded
        };
        ActivitySource.AddActivityListener(listener);
        return listener;
    }

    [Fact]
    public async Task MinimalApi_ValidationProblem_EmitsRfc9110Type_W3CActivityTraceId_AndPathBaseInstance()
    {
        using var listener = CreateAspNetCoreActivityListener();
        using var host = await CreateHostAsync(configureEndpoints: endpoints =>
        {
            endpoints.MapPost("/users", () => Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["Email"] = ["The Email field is required."]
            }));
        });

        var client = host.GetTestClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/users");
        req.Headers.TryAddWithoutValidation("traceparent", TraceParentHeader);
        using var resp = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.Equal("application/problem+json", resp.Content.Headers.ContentType?.MediaType);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var root = doc.RootElement;

        Assert.Equal("https://tools.ietf.org/html/rfc9110#section-15.5.1", root.GetProperty("type").GetString());
        Assert.Equal("/api/v1/users", root.GetProperty("instance").GetString());
        var traceId = root.GetProperty("traceId").GetString();
        Assert.NotNull(traceId);
        Assert.Contains(W3CTraceId, traceId, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MinimalApi_UnhandledException_ReturnsProblemDetailsWithSecurityHeaders()
    {
        using var listener = CreateAspNetCoreActivityListener();
        using var host = await CreateHostAsync(configureEndpoints: endpoints =>
        {
            endpoints.MapGet("/boom", (HttpContext _) => throw new InvalidOperationException("boom"));
        });

        using var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/boom");
        req.Headers.TryAddWithoutValidation("traceparent", TraceParentHeader);
        using var resp = await host.GetTestClient().SendAsync(req);

        Assert.Equal(HttpStatusCode.InternalServerError, resp.StatusCode);
        Assert.Equal("application/problem+json", resp.Content.Headers.ContentType?.MediaType);
        Assert.True(resp.Headers.TryGetValues("X-Content-Type-Options", out var xcto) && xcto.Contains("nosniff"));

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var traceId = doc.RootElement.GetProperty("traceId").GetString();
        Assert.NotNull(traceId);
        Assert.Contains(W3CTraceId, traceId, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Mvc_ValidationError_EmitsRfc9110Type_W3CTraceId_AndPathBaseInstance()
    {
        using var listener = CreateAspNetCoreActivityListener();
        using var host = await CreateHostAsync(useControllers: true);

        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/test-mvc")
        {
            Content = new StringContent("""{"count": 5}""", Encoding.UTF8, "application/json")
        };
        req.Headers.TryAddWithoutValidation("traceparent", TraceParentHeader);
        using var resp = await host.GetTestClient().SendAsync(req);

        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.Equal("application/problem+json", resp.Content.Headers.ContentType?.MediaType);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var root = doc.RootElement;

        Assert.Equal("https://tools.ietf.org/html/rfc9110#section-15.5.1", root.GetProperty("type").GetString());
        Assert.Equal("Request validation failed.", root.GetProperty("title").GetString());
        Assert.Equal("/api/v1/test-mvc", root.GetProperty("instance").GetString());
        var traceId = root.GetProperty("traceId").GetString();
        Assert.NotNull(traceId);
        Assert.Contains(W3CTraceId, traceId, StringComparison.Ordinal);
        Assert.True(root.GetProperty("errors").TryGetProperty("Name", out _));
    }

    [Fact]
    public async Task Mvc_BindingExceptionModelError_UsesSafeNonEmptyFallbackMessage()
    {
        using var host = await CreateHostAsync(useControllers: true);

        // Invalid JSON triggers a JSON deserialization exception ModelError with empty ErrorMessage
        using var content = new StringContent("""{"name":"ok","count":"not-an-int"}""", Encoding.UTF8, "application/json");
        using var resp = await host.GetTestClient().PostAsync("/api/v1/test-mvc", content);

        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var errors = doc.RootElement.GetProperty("errors");
        var allMessages = errors.EnumerateObject()
            .SelectMany(p => p.Value.EnumerateArray().Select(v => v.GetString()))
            .ToList();

        Assert.NotEmpty(allMessages);
        Assert.All(allMessages, msg => Assert.False(string.IsNullOrWhiteSpace(msg)));
    }

    private static async Task<IHost> CreateHostAsync(
        bool useControllers = false,
        Action<Microsoft.AspNetCore.Routing.IEndpointRouteBuilder>? configureEndpoints = null)
    {
        var host = new HostBuilder()
            .UseEnvironment(Environments.Production)
            .ConfigureAppConfiguration(cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>()))
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices((ctx, services) =>
                {
                    services.AddRouting();
                    if (useControllers)
                    {
                        services.AddControllers()
                            .AddApplicationPart(typeof(TestMvcController).Assembly);
                    }

                    services.AddApiShieldPack(ctx.Configuration, o =>
                    {
                        o.Cors.AllowedOrigins.Add("https://app.example.com");
                    });
                });
                webBuilder.Configure(app =>
                {
                    app.UsePathBase("/api/v1");
                    app.UseApiShieldPack();
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        if (useControllers)
                        {
                            endpoints.MapControllers();
                        }

                        configureEndpoints?.Invoke(endpoints);
                    });
                });
            })
            .Build();

        await host.StartAsync();
        return host;
    }
}

[ApiController]
[Route("test-mvc")]
public sealed class TestMvcController : ControllerBase
{
    [HttpPost]
    public IActionResult Post([FromBody] TestMvcRequest request)
    {
        return Ok(request);
    }
}

public sealed class TestMvcRequest
{
    [Required]
    public string Name { get; set; } = string.Empty;

    public int Count { get; set; }
}
