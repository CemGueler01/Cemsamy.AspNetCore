using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using StackExchange.Redis;
using Xunit;

namespace Cemsamy.AspNetCore.TokenRevocationKit.Tests;

public sealed class TokenRevocationMiddlewareIntegrationTests
{
    [Fact]
    public async Task Middleware_ValidThenRevokedByJtiAndRawToken_EnforcesRfc6750Unauthorized()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore();

        using var host = await CreateTestHostAsync(timeProvider, store, opts =>
        {
            opts.Provider = TokenRevocationProvider.Hybrid;
            opts.FailureMode = TokenRevocationFailureMode.FailClosed;
        });

        using var client = host.GetTestClient();
        var blacklist = host.Services.GetRequiredService<ITokenBlacklistService>();

        // 1. Valid authenticated token succeeds
        using (var request = new HttpRequestMessage(HttpMethod.Get, "/protected"))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "valid:jti-100");
            using var response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        // 2. Revoke by jti -> 401 with WWW-Authenticate: Bearer error="invalid_token"
        await blacklist.BlacklistTokenAsync("jti-100", TimeSpan.FromMinutes(15));
        using (var request = new HttpRequestMessage(HttpMethod.Get, "/protected"))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "valid:jti-100");
            using var response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Contains("Bearer", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
            Assert.Contains("invalid_token", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        }

        // 3. Revoke another token by raw bearer token string -> 401
        await blacklist.BlacklistTokenAsync("valid:jti-200", TimeSpan.FromMinutes(15));
        using (var request = new HttpRequestMessage(HttpMethod.Get, "/protected"))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "valid:jti-200");
            using var response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Contains("invalid_token", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Middleware_AnonymousMalformedAndInvalidBearer_PerformsZeroStoreCallsAndNeverReturns500()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore();

        using var host = await CreateTestHostAsync(timeProvider, store, opts =>
        {
            opts.Provider = TokenRevocationProvider.Redis;
        });

        using var client = host.GetTestClient();

        // Anonymous endpoint
        using (var publicResp = await client.GetAsync("/public"))
        {
            Assert.Equal(HttpStatusCode.OK, publicResp.StatusCode);
        }

        // Protected without Authorization header
        using (var noAuthResp = await client.GetAsync("/protected"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, noAuthResp.StatusCode);
        }

        // Malformed whitespace-only Bearer header ("Authorization: Bearer   ")
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/protected"))
        {
            req.Headers.TryAddWithoutValidation("Authorization", "Bearer   ");
            using var blankBearerResp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, blankBearerResp.StatusCode);
        }

        // Invalid JWT token
        using (var req = new HttpRequestMessage(HttpMethod.Get, "/protected"))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "forged.jwt.token");
            using var forgedResp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, forgedResp.StatusCode);
        }

        Assert.Equal(0, store.GetCallCount);
        Assert.Equal(0, store.SetCallCount);
    }

    [Theory]
    [InlineData(TokenRevocationFailureMode.FailClosed, HttpStatusCode.Unauthorized)]
    [InlineData(TokenRevocationFailureMode.Throw, HttpStatusCode.ServiceUnavailable)]
    public async Task Middleware_StoreOutageOnAuthenticatedRequest_NeverReturns200(
        TokenRevocationFailureMode mode,
        HttpStatusCode expectedStatus)
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore
        {
            OnGetAsync = (_, _) => throw new RedisConnectionException(ConnectionFailureType.UnableToConnect, "Outage")
        };

        using var host = await CreateTestHostAsync(timeProvider, store, opts =>
        {
            opts.Provider = TokenRevocationProvider.Redis;
            opts.FailureMode = mode;
        });

        using var client = host.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/protected");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "valid:jti-999");

        using var response = await client.SendAsync(request);

        Assert.Equal(expectedStatus, response.StatusCode);
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task UseTokenRevocation_WithoutAddTokenRevocationKit_ThrowsFast()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        var app = builder.Build();

        Assert.Throws<InvalidOperationException>(() => app.UseTokenRevocation());
        await app.DisposeAsync();
    }

    private static async Task<IHost> CreateTestHostAsync(
        TimeProvider timeProvider,
        ITokenRevocationRedisStore redisStore,
        Action<TokenRevocationOptions> configure)
    {
        var hostBuilder = new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddSingleton(timeProvider);
                    services.AddSingleton(redisStore);
                    services.AddAuthentication(TestBearerHandler.SchemeName)
                        .AddScheme<AuthenticationSchemeOptions, TestBearerHandler>(TestBearerHandler.SchemeName, _ => { });
                    services.AddAuthorization();
                    services.AddTokenRevocationKit(opts =>
                    {
                        opts.RedisConnectionString = "localhost:6379";
                        configure(opts);
                    });
                });
                webHost.Configure(app =>
                {
                    app.UseRouting();
                    app.UseAuthentication();
                    app.UseTokenRevocation();
                    app.UseAuthorization();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapGet("/public", () => Results.Ok("ok")).AllowAnonymous();
                        endpoints.MapGet("/protected", () => Results.Ok("secret")).RequireAuthorization();
                    });
                });
            });

        return await hostBuilder.StartAsync();
    }

    private sealed class TestBearerHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public const string SchemeName = "Bearer";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var header = Request.Headers.Authorization.ToString();
            if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            var token = header["Bearer ".Length..].Trim();
            if (!token.StartsWith("valid:", StringComparison.Ordinal))
            {
                return Task.FromResult(AuthenticateResult.Fail("Invalid bearer token."));
            }

            var jti = token["valid:".Length..];
            var identity = new ClaimsIdentity(
                [
                    new Claim("sub", "user-1"),
                    new Claim("jti", jti)
                ],
                SchemeName);
            var principal = new ClaimsPrincipal(identity);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, SchemeName)));
        }
    }
}
