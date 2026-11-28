using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests;

public sealed class RateLimitingHttpIntegrationTests
{
    [Fact]
    public async Task AuthPolicy_EnforcesLimitAndReturnsRfc9457ProblemDetails()
    {
        bool notificationInvoked = false;
        await using TestAppHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 2;
                options.Auth.Window = TimeSpan.FromSeconds(30);
                options.Auth.SegmentsPerWindow = 3;
                options.OnRejectedNotification = (_, _) =>
                {
                    notificationInvoked = true;
                    return ValueTask.CompletedTask;
                };
            },
            registerProblemDetails: true);

        using var client = host.CreateClient(IPAddress.Parse("198.51.100.10"));

        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/auth/login", null)).StatusCode);

        using var rejectedRequest = new HttpRequestMessage(HttpMethod.Post, "/auth/login?token=supersecret");
        rejectedRequest.Headers.Add("X-Test-Start-Activity", "true");
        using HttpResponseMessage rejected = await client.SendAsync(rejectedRequest);

        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.True(notificationInvoked);
        Assert.Equal("application/problem+json", rejected.Content.Headers.ContentType?.MediaType);
        Assert.Contains("no-store", rejected.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);

        using JsonDocument doc = await JsonDocument.ParseAsync(await rejected.Content.ReadAsStreamAsync());
        JsonElement root = doc.RootElement;

        // When SlidingWindow omits RetryAfter metadata and DefaultRetryAfter is null, neither header nor body invents 60s
        Assert.False(rejected.Headers.Contains("Retry-After"));
        Assert.False(root.TryGetProperty("retryAfterSeconds", out _));

        Assert.Equal("https://tools.ietf.org/html/rfc6585#section-4", root.GetProperty("type").GetString());
        Assert.Equal("Too Many Requests", root.GetProperty("title").GetString());
        Assert.Equal(429, root.GetProperty("status").GetInt32());
        Assert.Equal("Rate limit exceeded. Please try again later.", root.GetProperty("detail").GetString());
        Assert.Equal("/auth/login", root.GetProperty("instance").GetString());
        Assert.DoesNotContain("supersecret", root.GetRawText(), StringComparison.Ordinal);

        string? traceId = root.GetProperty("traceId").GetString();
        Assert.NotNull(traceId);
        Assert.StartsWith("00-", traceId, StringComparison.Ordinal); // W3C Activity.Current.Id format
    }

    [Fact]
    public async Task FixedWindowAndDefaultRetryAfter_EmitMatchingRetryAfterHeaderAndBody()
    {
        await using TestAppHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.Algorithm = RateLimiterAlgorithm.FixedWindow;
                options.Auth.PermitLimit = 1;
                options.Auth.Window = TimeSpan.FromSeconds(15);
                options.PasswordReset.PermitLimit = 1;
                options.ProblemDetails.DefaultRetryAfter = TimeSpan.FromSeconds(14.2);
            },
            registerProblemDetails: true);

        using var client = host.CreateClient(IPAddress.Parse("198.51.100.11"));

        // 1. FixedWindow emits lease RetryAfter metadata
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/auth/login", null)).StatusCode);
        using HttpResponseMessage fixedRejected = await client.PostAsync("/auth/login", null);

        Assert.Equal(HttpStatusCode.TooManyRequests, fixedRejected.StatusCode);
        Assert.True(fixedRejected.Headers.TryGetValues("Retry-After", out IEnumerable<string>? fixedHeaderValues));
        long fixedHeaderSeconds = long.Parse(Assert.Single(fixedHeaderValues), System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(fixedHeaderSeconds, 1L, 15L);

        using JsonDocument fixedDoc = await JsonDocument.ParseAsync(await fixedRejected.Content.ReadAsStreamAsync());
        Assert.Equal(fixedHeaderSeconds, fixedDoc.RootElement.GetProperty("retryAfterSeconds").GetInt64());

        // 2. SlidingWindow without metadata falls back to configured DefaultRetryAfter (14.2s -> 15)
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/auth/password-reset", null)).StatusCode);
        using HttpResponseMessage defaultRejected = await client.PostAsync("/auth/password-reset", null);

        Assert.Equal(HttpStatusCode.TooManyRequests, defaultRejected.StatusCode);
        Assert.True(defaultRejected.Headers.TryGetValues("Retry-After", out IEnumerable<string>? defaultHeaderValues));
        Assert.Equal("15", Assert.Single(defaultHeaderValues));

        using JsonDocument defaultDoc = await JsonDocument.ParseAsync(await defaultRejected.Content.ReadAsStreamAsync());
        Assert.Equal(15L, defaultDoc.RootElement.GetProperty("retryAfterSeconds").GetInt64());
    }

    [Fact]
    public async Task FallbackJsonWriter_WithoutAddProblemDetails_EmitsProblemJson()
    {
        await using TestAppHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.PasswordReset.PermitLimit = 1;
                options.PasswordReset.Window = TimeSpan.FromMinutes(1);
                options.PasswordReset.SegmentsPerWindow = 2;
            },
            registerProblemDetails: false);

        using var client = host.CreateClient(IPAddress.Parse("198.51.100.20"));

        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/auth/password-reset", null)).StatusCode);
        using HttpResponseMessage rejected = await client.PostAsync("/auth/password-reset?code=123456", null);

        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.Equal("application/problem+json", rejected.Content.Headers.ContentType?.MediaType);
        Assert.Contains("no-store", rejected.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);

        using JsonDocument doc = await JsonDocument.ParseAsync(await rejected.Content.ReadAsStreamAsync());
        JsonElement root = doc.RootElement;

        Assert.Equal("https://tools.ietf.org/html/rfc6585#section-4", root.GetProperty("type").GetString());
        Assert.Equal(429, root.GetProperty("status").GetInt32());
        Assert.Equal("/auth/password-reset", root.GetProperty("instance").GetString());
        Assert.DoesNotContain("123456", root.GetRawText(), StringComparison.Ordinal);
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("traceId").GetString()));
    }

    [Fact]
    public async Task GlobalLimiter_ActsAsTrueFallback_AndBypassesHealthAndCorsOptions()
    {
        await using TestAppHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Global.PermitLimit = 2;
                options.Global.Window = TimeSpan.FromMinutes(1);
                options.Global.SegmentsPerWindow = 2;
                options.Api.PermitLimit = 5;
                options.Api.Window = TimeSpan.FromMinutes(1);
                options.Api.SegmentsPerWindow = 2;
            },
            registerProblemDetails: true);

        using var client = host.CreateClient(IPAddress.Parse("203.0.113.5"));

        // Endpoint with explicit "api" policy (PermitLimit = 5) must NOT be capped at Global.PermitLimit (2)
        for (int i = 0; i < 5; i++)
        {
            using HttpResponseMessage ok = await client.GetAsync("/api/data");
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }

        using HttpResponseMessage apiLimited = await client.GetAsync("/api/data");
        Assert.Equal(HttpStatusCode.TooManyRequests, apiLimited.StatusCode);

        // /health and /health/detail and OPTIONS bypass GlobalLimiter
        for (int i = 0; i < 6; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/detail")).StatusCode);

            using var preflight = new HttpRequestMessage(HttpMethod.Options, "/public/items");
            Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(preflight)).StatusCode);
        }

        // DisableRateLimiting endpoint also bypasses GlobalLimiter
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/unlimited")).StatusCode);
        }

        // /healthcheck must NOT bypass /health (segment boundary check) and is limited by GlobalLimiter (2)
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/healthcheck")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/healthcheck")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.GetAsync("/healthcheck")).StatusCode);
    }

    [Fact]
    public async Task GlobalLimiter_OptionsIsLimited_WhenBypassCorsPreflightIsFalse()
    {
        await using TestAppHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Global.PermitLimit = 1;
                options.Global.BypassCorsPreflight = false;
            });

        using var client = host.CreateClient(IPAddress.Parse("203.0.113.9"));

        using var first = new HttpRequestMessage(HttpMethod.Options, "/public/items");
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(first)).StatusCode);

        using var second = new HttpRequestMessage(HttpMethod.Options, "/public/items");
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(second)).StatusCode);
    }

    [Fact]
    public async Task HeadRequest_On429_ReturnsHeadersAndEmptyBody()
    {
        await using TestAppHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Global.Algorithm = RateLimiterAlgorithm.FixedWindow;
                options.Global.PermitLimit = 1;
                options.Global.Window = TimeSpan.FromSeconds(30);
            });

        using var client = host.CreateClient(IPAddress.Parse("203.0.113.15"));

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/public/items")).StatusCode);

        using var headRequest = new HttpRequestMessage(HttpMethod.Head, "/public/items");
        using HttpResponseMessage headResponse = await client.SendAsync(headRequest);

        Assert.Equal(HttpStatusCode.TooManyRequests, headResponse.StatusCode);
        Assert.Contains("no-store", headResponse.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.True(headResponse.Headers.Contains("Retry-After"));
        byte[] bodyBytes = await headResponse.Content.ReadAsByteArrayAsync();
        Assert.Empty(bodyBytes);
    }

    [Theory]
    [InlineData(RateLimiterAlgorithm.FixedWindow)]
    [InlineData(RateLimiterAlgorithm.TokenBucket)]
    public async Task AdditionalPolicy_SupportsFixedWindowAndTokenBucket(RateLimiterAlgorithm algorithm)
    {
        await using TestAppHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.AdditionalPolicies["export"] = new RateLimitPolicyOptions
                {
                    Algorithm = algorithm,
                    PermitLimit = 2,
                    Window = TimeSpan.FromMinutes(1),
                    TokensPerPeriod = 1,
                    ReplenishmentPeriod = TimeSpan.FromMinutes(1)
                };
            });

        using var client = host.CreateClient(IPAddress.Parse("203.0.113.40"));

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/export")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/export")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.GetAsync("/export")).StatusCode);
    }

    [Fact]
    public async Task OnRejected_WhenResponseHasStarted_ReturnsGracefullyWithoutThrowing()
    {
        await using TestAppHost host = await CreateHostAsync(configurePack: _ => { });
        RateLimiterOptions limiterOptions = host.Services.GetRequiredService<IOptions<RateLimiterOptions>>().Value;

        var httpContext = new DefaultHttpContext();
        httpContext.Response.Body = new MemoryStream();
        httpContext.Features.Set<Microsoft.AspNetCore.Http.Features.IHttpResponseFeature>(
            new StartedResponseFeature());

        Assert.True(httpContext.Response.HasStarted);

        var onRejectedContext = new OnRejectedContext
        {
            HttpContext = httpContext,
            Lease = new StaticFailedLease()
        };

        await limiterOptions.OnRejected!(onRejectedContext, CancellationToken.None);

        Assert.Equal(0, httpContext.Response.Body.Length);
    }

    [Fact]
    public async Task OnRejected_WhenClientAborts_HandlesOperationCanceledExceptionGracefully()
    {
        await using TestAppHost host = await CreateHostAsync(configurePack: _ => { });
        RateLimiterOptions limiterOptions = host.Services.GetRequiredService<IOptions<RateLimiterOptions>>().Value;

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var httpContext = new DefaultHttpContext
        {
            RequestAborted = cts.Token,
            RequestServices = host.Services
        };
        httpContext.Request.Method = HttpMethods.Get;
        httpContext.Request.Path = "/api/data";
        httpContext.Response.Body = new MemoryStream();

        var onRejectedContext = new OnRejectedContext
        {
            HttpContext = httpContext,
            Lease = new StaticFailedLease()
        };

        await limiterOptions.OnRejected!(onRejectedContext, cts.Token);

        Assert.Equal(StatusCodes.Status429TooManyRequests, httpContext.Response.StatusCode);
    }

    private static async Task<TestAppHost> CreateHostAsync(
        Action<RateLimitingPolicyPackOptions> configurePack,
        bool registerProblemDetails = true)
    {
        var builder = new HostBuilder()
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices(services =>
                {
                    services.AddRouting();
                    if (registerProblemDetails)
                    {
                        services.AddProblemDetails();
                    }

                    services.AddRateLimitingPolicyPack(configurePack);
                });
                webBuilder.Configure(app =>
                {
                    // Test harness middleware simulating TCP peer IP and server-side Activity
                    app.Use(async (context, next) =>
                    {
                        Activity? serverActivity = null;
                        if (context.Request.Headers.ContainsKey("X-Test-Start-Activity"))
                        {
                            serverActivity = new Activity("server-request").Start();
                        }

                        try
                        {
                            if (context.Request.Headers.TryGetValue("X-Test-Peer-Ip", out var peerIp) &&
                                IPAddress.TryParse(peerIp.ToString(), out IPAddress? parsed))
                            {
                                context.Connection.RemoteIpAddress = parsed;
                            }

                            if (context.Request.Headers.TryGetValue("X-Test-Auth-User", out var authUser))
                            {
                                context.User = new ClaimsPrincipal(new ClaimsIdentity(
                                    [new Claim("sub", authUser.ToString())],
                                    authenticationType: "TestBearer"));
                            }

                            await next();
                        }
                        finally
                        {
                            serverActivity?.Stop();
                        }
                    });

                    app.UseRouting();
                    app.UseRateLimitingPolicyPack();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapPost("/auth/login", () => Results.Ok("ok"))
                            .RequireRateLimiting(RateLimitingPolicyNames.Auth);

                        endpoints.MapPost("/auth/password-reset", () => Results.Ok("ok"))
                            .RequireRateLimiting(RateLimitingPolicyNames.PasswordReset);

                        endpoints.MapGet("/api/data", () => Results.Ok("ok"))
                            .RequireRateLimiting(RateLimitingPolicyNames.Api);

                        endpoints.MapGet("/export", () => Results.Ok("ok"))
                            .RequireRateLimiting("export");

                        endpoints.MapGet("/public/items", () => Results.Ok("ok"));
                        endpoints.MapMethods("/public/items", ["OPTIONS"], () => Results.Ok("preflight"));

                        endpoints.MapGet("/health", () => Results.Ok("healthy"));
                        endpoints.MapGet("/health/detail", () => Results.Ok("healthy"));
                        endpoints.MapGet("/healthcheck", () => Results.Ok("check"));

                        endpoints.MapGet("/unlimited", () => Results.Ok("ok"))
                            .DisableRateLimiting();
                    });
                });
            });

        IHost host = await builder.StartAsync();
        return new TestAppHost(host);
    }

    private sealed class TestAppHost : IAsyncDisposable
    {
        private readonly IHost _host;

        public TestAppHost(IHost host)
        {
            _host = host;
        }

        public IServiceProvider Services => _host.Services;

        public HttpClient CreateClient(IPAddress? peerIp)
        {
            HttpClient client = _host.GetTestClient();
            if (peerIp is not null)
            {
                client.DefaultRequestHeaders.Add("X-Test-Peer-Ip", peerIp.ToString());
            }

            return client;
        }

        public async ValueTask DisposeAsync()
        {
            await _host.StopAsync();
            _host.Dispose();
        }
    }

    private sealed class StartedResponseFeature : Microsoft.AspNetCore.Http.Features.HttpResponseFeature
    {
        public override bool HasStarted => true;
    }

    private sealed class StaticFailedLease : RateLimitLease
    {
        public override bool IsAcquired => false;

        public override IEnumerable<string> MetadataNames => [];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            metadata = null;
            return false;
        }
    }
}
