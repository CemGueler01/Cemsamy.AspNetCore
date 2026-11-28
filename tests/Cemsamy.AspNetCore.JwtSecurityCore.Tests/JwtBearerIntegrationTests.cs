using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Cemsamy.AspNetCore.JwtSecurityCore.Tests;

public sealed class JwtBearerIntegrationTests
{
    private const string SecretKey = "Integration-Test-Key-With-At-Least-64-Bytes-For-Algorithm-Tests-12345!";
    private const string RotatedSecretKey = "PostConfigured-Signing-Key-With-At-Least-64-Bytes-For-Tests-67890!";

    private static async Task<IHost> StartTestHostAsync(
        FakeTimeProvider? timeProvider = null,
        Action<IServiceCollection>? configureServices = null,
        Action<JwtBearerOptions>? configureJwtBearer = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();

        if (timeProvider is not null)
        {
            builder.Services.AddSingleton<TimeProvider>(timeProvider);
        }

        builder.Services.AddJwtSecurityCore(
            opts =>
            {
                opts.SecretKey = SecretKey;
                opts.Issuer = "https://auth.example.test";
                opts.Audience = "https://api.example.test";
                opts.AccessTokenExpirationMinutes = 15;
                opts.ClockSkew = TimeSpan.FromSeconds(30);
            },
            configureJwtBearer: configureJwtBearer);

        builder.Services.AddAuthorizationBuilder()
            .AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));

        configureServices?.Invoke(builder.Services);

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/me", (HttpContext context) =>
        {
            var subClaims = context.User.FindAll(JwtRegisteredClaimNames.Sub).Select(c => c.Value).ToArray();
            var nameIdClaims = context.User.FindAll(ClaimTypes.NameIdentifier).Select(c => c.Value).ToArray();
            return Results.Ok(new
            {
                SubCount = subClaims.Length,
                Sub = subClaims.FirstOrDefault(),
                NameIdentifierCount = nameIdClaims.Length,
                IsAdmin = context.User.IsInRole("Admin")
            });
        }).RequireAuthorization();

        app.MapGet("/admin", () => Results.Ok(new { Status = "ok" }))
            .RequireAuthorization("AdminOnly");

        await app.StartAsync();
        return app;
    }

    [Fact]
    public async Task AuthorizedEndpoints_SingleSubClaimAndRoleAuthorization_Enforced()
    {
        using var host = await StartTestHostAsync();
        var client = host.GetTestClient();
        var tokenService = host.Services.GetRequiredService<IJwtTokenService>();

        var userId = Guid.NewGuid();
        var adminPair = tokenService.GenerateTokens(userId, "admin@example.test", "Admin");
        var userPair = tokenService.GenerateTokens(Guid.NewGuid(), "user@example.test", "User");

        // Unauthenticated -> 401
        var unauthResponse = await client.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthResponse.StatusCode);

        // Authenticated Admin -> 200 with single sub claim and zero NameIdentifier duplicates
        using var adminReq = new HttpRequestMessage(HttpMethod.Get, "/me");
        adminReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminPair.AccessToken);
        var meResponse = await client.SendAsync(adminReq);
        Assert.Equal(HttpStatusCode.OK, meResponse.StatusCode);

        var payload = await meResponse.Content.ReadFromJsonAsync<MePayload>();
        Assert.NotNull(payload);
        Assert.Equal(1, payload!.SubCount);
        Assert.Equal(userId.ToString("D"), payload.Sub);
        Assert.Equal(0, payload.NameIdentifierCount);
        Assert.True(payload.IsAdmin);

        using var adminEndpointReq = new HttpRequestMessage(HttpMethod.Get, "/admin");
        adminEndpointReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminPair.AccessToken);
        var adminOk = await client.SendAsync(adminEndpointReq);
        Assert.Equal(HttpStatusCode.OK, adminOk.StatusCode);

        // Authenticated non-Admin -> 403 on AdminOnly endpoint
        using var forbiddenReq = new HttpRequestMessage(HttpMethod.Get, "/admin");
        forbiddenReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", userPair.AccessToken);
        var forbidden = await client.SendAsync(forbiddenReq);
        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);
    }

    [Fact]
    public async Task UnauthorizedResponses_DoNotLeakErrorDescription_AndRejectExpiredWrongAlgAndRefreshTokens()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        using var host = await StartTestHostAsync(timeProvider);
        var client = host.GetTestClient();
        var tokenService = host.Services.GetRequiredService<IJwtTokenService>();

        var pair = tokenService.GenerateTokens(Guid.NewGuid(), "alice@example.test", "Admin");

        // 1. Refresh token presented as Bearer access token -> 401
        using var refreshReq = new HttpRequestMessage(HttpMethod.Get, "/me");
        refreshReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pair.RefreshToken);
        var refreshRes = await client.SendAsync(refreshReq);
        Assert.Equal(HttpStatusCode.Unauthorized, refreshRes.StatusCode);

        // 2. HS512 token against pinned HS256 -> 401
        var now = timeProvider.GetUtcNow();
        var hs512Jwt = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(
            new SecurityTokenDescriptor
            {
                Issuer = "https://auth.example.test",
                Audience = "https://api.example.test",
                Subject = new ClaimsIdentity([
                    new Claim(JwtRegisteredClaimNames.Sub, Guid.NewGuid().ToString("D")),
                    new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("D")),
                    new Claim("token_type", "access")
                ]),
                IssuedAt = now.UtcDateTime,
                NotBefore = now.UtcDateTime,
                Expires = now.AddMinutes(15).UtcDateTime,
                SigningCredentials = new SigningCredentials(
                    new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SecretKey)),
                    SecurityAlgorithms.HmacSha512),
                TokenType = "at+jwt"
            });

        using var wrongAlgReq = new HttpRequestMessage(HttpMethod.Get, "/me");
        wrongAlgReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", hs512Jwt);
        var wrongAlgRes = await client.SendAsync(wrongAlgReq);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongAlgRes.StatusCode);

        // 3. Expired token -> 401 without error_description leak in WWW-Authenticate
        timeProvider.Advance(TimeSpan.FromMinutes(16));
        using var expiredReq = new HttpRequestMessage(HttpMethod.Get, "/me");
        expiredReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pair.AccessToken);
        var expiredRes = await client.SendAsync(expiredReq);
        Assert.Equal(HttpStatusCode.Unauthorized, expiredRes.StatusCode);

        var wwwAuth = string.Join(" ", expiredRes.Headers.WwwAuthenticate.Select(v => v.ToString()));
        Assert.DoesNotContain("error_description", wwwAuth, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task PostConfigureJwtSecurityOptions_StaysInSyncBetweenTokenServiceAndJwtBearer()
    {
        using var host = await StartTestHostAsync(configureServices: services =>
        {
            services.PostConfigure<JwtSecurityOptions>(opts =>
            {
                opts.SecretKey = RotatedSecretKey;
                opts.Issuer = "https://post-configured.example.test";
                opts.Audience = "https://post-api.example.test";
            });
        });

        var client = host.GetTestClient();
        var tokenService = host.Services.GetRequiredService<IJwtTokenService>();
        var pair = tokenService.GenerateTokens(Guid.NewGuid(), "sync@example.test", "User");

        using var req = new HttpRequestMessage(HttpMethod.Get, "/me");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pair.AccessToken);
        var res = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }

    [Fact]
    public async Task ConfigureJwtBearerHook_SupportsCustomOnTokenValidatedRevocationCheck()
    {
        var revokedJtis = new HashSet<string>(StringComparer.Ordinal);

        using var host = await StartTestHostAsync(configureJwtBearer: bearer =>
        {
            bearer.Events = new JwtBearerEvents
            {
                OnTokenValidated = context =>
                {
                    var jti = context.Principal?.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
                    if (jti is not null && revokedJtis.Contains(jti))
                    {
                        context.Fail("Token has been revoked.");
                    }

                    return Task.CompletedTask;
                }
            };
        });

        var client = host.GetTestClient();
        var tokenService = host.Services.GetRequiredService<IJwtTokenService>();
        var pair = tokenService.GenerateTokens(Guid.NewGuid(), "hook@example.test", "User");

        using var okReq = new HttpRequestMessage(HttpMethod.Get, "/me");
        okReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pair.AccessToken);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(okReq)).StatusCode);

        revokedJtis.Add(pair.AccessTokenId);

        using var revokedReq = new HttpRequestMessage(HttpMethod.Get, "/me");
        revokedReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pair.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(revokedReq)).StatusCode);
    }

    [Fact]
    public async Task DuplicateAddJwtSecurityCore_DoesNotThrowAndAuthenticatesRequests()
    {
        using var host = await StartTestHostAsync(configureServices: services =>
        {
            services.AddJwtSecurityCore(opts =>
            {
                opts.SigningKeyId = "second-registration";
            });
        });

        var client = host.GetTestClient();
        var tokenService = host.Services.GetRequiredService<IJwtTokenService>();
        var pair = tokenService.GenerateTokens(Guid.NewGuid(), "dup@example.test", "User");

        using var req = new HttpRequestMessage(HttpMethod.Get, "/me");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pair.AccessToken);
        var res = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }

    private sealed record MePayload(int SubCount, string? Sub, int NameIdentifierCount, bool IsAdmin);
}
