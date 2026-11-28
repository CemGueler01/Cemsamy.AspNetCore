using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests;

public sealed class RateLimitingSecurityTests
{
    [Fact]
    public async Task SpoofableHeaders_AreIgnoredWithoutTrustedForwardedHeaders()
    {
        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 2;
                options.Auth.Window = TimeSpan.FromMinutes(1);
            });

        using HttpClient attackerClient = host.CreateClient(IPAddress.Parse("198.51.100.77"));

        for (int i = 0; i < 2; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
            req.Headers.Add("X-Forwarded-For", $"203.0.113.{i + 1}");
            req.Headers.Add("X-Real-IP", $"203.0.113.{i + 10}");
            req.Headers.Add("CF-Connecting-IP", $"203.0.113.{i + 20}");
            req.Headers.Add("True-Client-IP", $"203.0.113.{i + 30}");
            req.Headers.Add("X-Client-IP", $"203.0.113.{i + 40}");
            req.Headers.Add("X-User-Id", $"spoofed-{i}");

            Assert.Equal(HttpStatusCode.OK, (await attackerClient.SendAsync(req)).StatusCode);
        }

        // Third request with completely different spoofed headers still hits the same RemoteIpAddress bucket
        using var thirdReq = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
        thirdReq.Headers.Add("X-Forwarded-For", "1.1.1.1");
        thirdReq.Headers.Add("X-Real-IP", "8.8.8.8");
        thirdReq.Headers.Add("X-User-Id", "another-user");

        using HttpResponseMessage rejected = await attackerClient.SendAsync(thirdReq);
        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
    }

    [Fact]
    public async Task TrustedUseForwardedHeaders_IsolatesClientsBehindKnownProxy_AndBlocksUntrustedProxy()
    {
        IPAddress trustedProxy = IPAddress.Parse("10.0.0.10");
        IPAddress untrustedPeer = IPAddress.Parse("198.51.100.99");

        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 1;
                options.Auth.Window = TimeSpan.FromMinutes(1);
            },
            enableForwardedHeaders: true,
            knownProxy: trustedProxy);

        // Two distinct clients behind the trusted proxy get separate buckets
        using HttpClient proxyClient = host.CreateClient(trustedProxy);

        using var clientAReq1 = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
        clientAReq1.Headers.Add("X-Forwarded-For", "203.0.113.10");
        Assert.Equal(HttpStatusCode.OK, (await proxyClient.SendAsync(clientAReq1)).StatusCode);

        using var clientBReq1 = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
        clientBReq1.Headers.Add("X-Forwarded-For", "203.0.113.11");
        Assert.Equal(HttpStatusCode.OK, (await proxyClient.SendAsync(clientBReq1)).StatusCode);

        // Client A is now limited
        using var clientAReq2 = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
        clientAReq2.Headers.Add("X-Forwarded-For", "203.0.113.10");
        Assert.Equal(HttpStatusCode.TooManyRequests, (await proxyClient.SendAsync(clientAReq2)).StatusCode);

        // Untrusted peer cannot spoof X-Forwarded-For
        using HttpClient attackerClient = host.CreateClient(untrustedPeer);
        using var spoofReq1 = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
        spoofReq1.Headers.Add("X-Forwarded-For", "203.0.113.200");
        Assert.Equal(HttpStatusCode.OK, (await attackerClient.SendAsync(spoofReq1)).StatusCode);

        using var spoofReq2 = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
        spoofReq2.Headers.Add("X-Forwarded-For", "203.0.113.201");
        Assert.Equal(HttpStatusCode.TooManyRequests, (await attackerClient.SendAsync(spoofReq2)).StatusCode);
    }

    [Fact]
    public async Task Ipv6RotationWithinSameSlash64_SharesSingleBucket_WhileDifferentSlash64IsIsolated()
    {
        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 2;
                options.Auth.Window = TimeSpan.FromMinutes(1);
            });

        using var ip1 = host.CreateClient(IPAddress.Parse("2001:db8:1:2::1"));
        using var ip2 = host.CreateClient(IPAddress.Parse("2001:db8:1:2::2"));
        using var ip3 = host.CreateClient(IPAddress.Parse("2001:db8:1:2:ffff::99"));
        using var otherSubnet = host.CreateClient(IPAddress.Parse("2001:db8:1:3::1"));

        Assert.Equal(HttpStatusCode.OK, (await ip1.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ip2.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await ip3.PostAsync("/auth/login", null)).StatusCode);

        // Separate /64 allocation remains unaffected
        Assert.Equal(HttpStatusCode.OK, (await otherSubnet.PostAsync("/auth/login", null)).StatusCode);
    }

    [Fact]
    public async Task Ipv4MappedIpv6Addresses_DoNotCollapseAcrossDistinctClients()
    {
        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 1;
                options.Auth.Window = TimeSpan.FromMinutes(1);
            });

        using var mapped1 = host.CreateClient(IPAddress.Parse("::ffff:198.51.100.1"));
        using var mapped2 = host.CreateClient(IPAddress.Parse("::ffff:198.51.100.2"));

        Assert.Equal(HttpStatusCode.OK, (await mapped1.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await mapped2.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await mapped1.PostAsync("/auth/login", null)).StatusCode);
    }

    [Fact]
    public async Task UnauthenticatedSpoofedAuthorizationHeader_DoesNotBypassIpPartitioning()
    {
        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Api.PermitLimit = 1;
                options.Api.Window = TimeSpan.FromMinutes(1);
                options.Api.PartitionStrategy = PartitionKeyStrategy.AuthenticatedUserOrIp;
            });

        using var attacker = host.CreateClient(IPAddress.Parse("198.51.100.50"));

        using var req1 = new HttpRequestMessage(HttpMethod.Get, "/api/data");
        req1.Headers.TryAddWithoutValidation("Authorization", "Bearer spoofed.jwt.user1");
        Assert.Equal(HttpStatusCode.OK, (await attacker.SendAsync(req1)).StatusCode);

        // Changing the unverified Bearer token does NOT create a new user partition
        using var req2 = new HttpRequestMessage(HttpMethod.Get, "/api/data");
        req2.Headers.TryAddWithoutValidation("Authorization", "Bearer spoofed.jwt.user2");
        Assert.Equal(HttpStatusCode.TooManyRequests, (await attacker.SendAsync(req2)).StatusCode);
    }

    [Fact]
    public async Task AuthenticatedUsersBehindSharedNat_AreIsolatedFromEachOther()
    {
        IPAddress sharedCorporateNatIp = IPAddress.Parse("198.51.100.88");

        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Api.PermitLimit = 1;
                options.Api.Window = TimeSpan.FromMinutes(1);
                options.Api.PartitionStrategy = PartitionKeyStrategy.AuthenticatedUserOrIp;
            });

        using var aliceClient = host.CreateClient(sharedCorporateNatIp, authenticatedUserId: "alice");
        using var bobClient = host.CreateClient(sharedCorporateNatIp, authenticatedUserId: "bob");

        Assert.Equal(HttpStatusCode.OK, (await aliceClient.GetAsync("/api/data")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await aliceClient.GetAsync("/api/data")).StatusCode);

        // Bob behind the exact same NAT IP still has full quota
        Assert.Equal(HttpStatusCode.OK, (await bobClient.GetAsync("/api/data")).StatusCode);
    }

    [Fact]
    public async Task MissingClientIpBehavior_FailClosed_RejectsImmediatelyOnFirstRequest()
    {
        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 10;
                options.Partitioning.MissingClientIpBehavior = MissingClientIpBehavior.FailClosed;
            });

        // No peer IP set -> RemoteIpAddress is null
        using var client = host.CreateClient(peerIp: null);

        using HttpResponseMessage response = await client.PostAsync("/auth/login", null);
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);
        // No Retry-After header when lease metadata is absent and DefaultRetryAfter is null
        Assert.False(response.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task MissingClientIpBehavior_SharedFallback_PermitsUpToLimitOnFallbackUnknown()
    {
        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 2;
                options.Partitioning.MissingClientIpBehavior = MissingClientIpBehavior.UseSharedFallbackPartition;
            });

        using var client = host.CreateClient(peerIp: null);

        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.PostAsync("/auth/login", null)).StatusCode);
    }

    [Fact]
    public async Task QueueLimitZero_RejectsConcurrentBurstImmediately()
    {
        var enteredEndpoint = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseEndpoint = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 1;
                options.Auth.QueueLimit = 0;
            },
            slowEndpointEntered: enteredEndpoint,
            slowEndpointGate: releaseEndpoint);

        using var client = host.CreateClient(IPAddress.Parse("198.51.100.120"));

        Task<HttpResponseMessage> firstTask = client.GetAsync("/slow");
        try
        {
            await enteredEndpoint.Task.WaitAsync(TimeSpan.FromSeconds(5));

            // Second concurrent request while first is still holding the permit must reject immediately with 429
            using HttpResponseMessage second = await client.GetAsync("/slow");
            Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
        }
        finally
        {
            releaseEndpoint.TrySetResult();
        }

        using HttpResponseMessage first = await firstTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
    }

    [Fact]
    public async Task CardinalityCapOverflow_RoutesExcessIpsToSharedOverflowPartition()
    {
        await using SecurityTestHost host = await CreateHostAsync(
            configurePack: options =>
            {
                options.Auth.PermitLimit = 1;
                options.Auth.Window = TimeSpan.FromMinutes(1);
                options.Partitioning.MaxTrackedPartitionsPerPolicy = 2;
            });

        using var ip1 = host.CreateClient(IPAddress.Parse("203.0.113.1"));
        using var ip2 = host.CreateClient(IPAddress.Parse("203.0.113.2"));
        using var ip3 = host.CreateClient(IPAddress.Parse("203.0.113.3"));
        using var ip4 = host.CreateClient(IPAddress.Parse("203.0.113.4"));

        // First 2 IPs get dedicated tracked partitions
        Assert.Equal(HttpStatusCode.OK, (await ip1.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ip2.PostAsync("/auth/login", null)).StatusCode);

        // IP3 gets overflow:shared (PermitLimit=1) -> 200; IP4 also maps to overflow:shared -> immediate 429
        Assert.Equal(HttpStatusCode.OK, (await ip3.PostAsync("/auth/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await ip4.PostAsync("/auth/login", null)).StatusCode);
    }

    private static async Task<SecurityTestHost> CreateHostAsync(
        Action<RateLimitingPolicyPackOptions> configurePack,
        bool enableForwardedHeaders = false,
        IPAddress? knownProxy = null,
        TaskCompletionSource? slowEndpointEntered = null,
        TaskCompletionSource? slowEndpointGate = null)
    {
        var builder = new HostBuilder()
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddProblemDetails();

                    if (enableForwardedHeaders)
                    {
                        services.Configure<ForwardedHeadersOptions>(fwd =>
                        {
                            fwd.ForwardedHeaders = ForwardedHeaders.XForwardedFor;
                            if (knownProxy is not null)
                            {
                                fwd.KnownProxies.Add(knownProxy);
                            }
                        });
                    }

                    services.AddRateLimitingPolicyPack(configurePack);
                });
                webBuilder.Configure(app =>
                {
                    app.Use(async (context, next) =>
                    {
                        if (context.Request.Headers.TryGetValue("X-Test-Peer-Ip", out var peerIp) &&
                            IPAddress.TryParse(peerIp.ToString(), out IPAddress? parsed))
                        {
                            context.Connection.RemoteIpAddress = parsed;
                        }

                        if (context.Request.Headers.TryGetValue("X-Test-Authenticated-User", out var userId))
                        {
                            context.User = new ClaimsPrincipal(new ClaimsIdentity(
                                [new Claim("sub", userId.ToString())],
                                authenticationType: "VerifiedJwt"));
                        }

                        await next();
                    });

                    if (enableForwardedHeaders)
                    {
                        app.UseForwardedHeaders();
                    }

                    app.UseRouting();
                    app.UseRateLimitingPolicyPack();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapPost("/auth/login", () => Results.Ok("ok"))
                            .RequireRateLimiting(RateLimitingPolicyNames.Auth);

                        endpoints.MapGet("/api/data", () => Results.Ok("ok"))
                            .RequireRateLimiting(RateLimitingPolicyNames.Api);

                        endpoints.MapGet("/slow", async () =>
                        {
                            slowEndpointEntered?.TrySetResult();
                            if (slowEndpointGate is not null)
                            {
                                await slowEndpointGate.Task;
                            }

                            return Results.Ok("ok");
                        }).RequireRateLimiting(RateLimitingPolicyNames.Auth);
                    });
                });
            });

        IHost host = await builder.StartAsync();
        return new SecurityTestHost(host);
    }

    private sealed class SecurityTestHost : IAsyncDisposable
    {
        private readonly IHost _host;

        public SecurityTestHost(IHost host)
        {
            _host = host;
        }

        public HttpClient CreateClient(IPAddress? peerIp, string? authenticatedUserId = null)
        {
            HttpClient client = _host.GetTestClient();
            if (peerIp is not null)
            {
                client.DefaultRequestHeaders.Add("X-Test-Peer-Ip", peerIp.ToString());
            }

            if (authenticatedUserId is not null)
            {
                client.DefaultRequestHeaders.Add("X-Test-Authenticated-User", authenticatedUserId);
            }

            return client;
        }

        public async ValueTask DisposeAsync()
        {
            await _host.StopAsync();
            _host.Dispose();
        }
    }
}
