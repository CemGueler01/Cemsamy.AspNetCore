using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Cemsamy.AspNetCore.JwtSecurityCore.Tests;

public sealed class JwtTokenServiceTests
{
    private const string PrimarySecret = "Primary-Signing-Key-With-Over-64-Bytes-Entropy-For-Algorithm-Tests-01!";
    private const string SecondarySecret = "Rotated-Signing-Key-With-Over-64-Bytes-Entropy-For-Algorithm-Tests-02!";

    private static (JwtTokenService Service, FakeTimeProvider TimeProvider, TestOptionsMonitor<JwtSecurityOptions> Monitor)
        CreateService(Action<JwtSecurityOptions>? configure = null)
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var options = new JwtSecurityOptions
        {
            SecretKey = PrimarySecret,
            SigningKeyId = "key-v1",
            Issuer = "https://auth.example.test",
            Audience = "https://api.example.test",
            AccessTokenExpirationMinutes = 15,
            RefreshTokenExpirationDays = 7,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
        configure?.Invoke(options);

        var monitor = new TestOptionsMonitor<JwtSecurityOptions>(options);
        var service = new JwtTokenService(monitor, timeProvider);
        return (service, timeProvider, monitor);
    }

    [Fact]
    public async Task GenerateTokens_EmitsExpectedClaimsHeadersAndTimestamps()
    {
        var (service, timeProvider, _) = CreateService();
        using var _ = service;

        var userId = Guid.NewGuid();
        var pair = service.GenerateTokens(
            userId,
            "alice@example.test",
            ["User", "Admin"],
            [new Claim("tenant_id", "acme")]);

        Assert.True(Guid.TryParse(pair.AccessTokenId, out var accessJti));
        Assert.True(Guid.TryParse(pair.RefreshTokenId, out var refreshJti));
        Assert.NotEqual(Guid.Empty, accessJti);
        Assert.NotEqual(Guid.Empty, refreshJti);
        Assert.NotEqual(pair.AccessTokenId, pair.RefreshTokenId);

        Assert.Equal(timeProvider.GetUtcNow().AddMinutes(15), pair.AccessTokenExpiresAtUtc);
        Assert.Equal(timeProvider.GetUtcNow().AddDays(7), pair.RefreshTokenExpiresAtUtc);

        var handler = new JsonWebTokenHandler { MapInboundClaims = false };
        var accessJwt = handler.ReadJsonWebToken(pair.AccessToken);
        var refreshJwt = handler.ReadJsonWebToken(pair.RefreshToken);

        Assert.Equal("at+jwt", accessJwt.Typ);
        Assert.Equal("rt+jwt", refreshJwt.Typ);
        Assert.Equal("key-v1", accessJwt.Kid);
        Assert.Equal("key-v1", refreshJwt.Kid);
        Assert.Equal(SecurityAlgorithms.HmacSha256, accessJwt.Alg);

        var accessValidation = await service.ValidateAccessTokenAsync(pair.AccessToken);
        Assert.True(accessValidation.IsValid);
        Assert.Equal(userId, accessValidation.UserId);
        Assert.Equal(pair.AccessTokenId, accessValidation.TokenId);
        Assert.NotNull(accessValidation.Principal);

        // Single sub claim and no duplicated ClaimTypes.NameIdentifier
        Assert.Single(accessValidation.Principal!.FindAll(JwtRegisteredClaimNames.Sub));
        Assert.Empty(accessValidation.Principal.FindAll(ClaimTypes.NameIdentifier));
        Assert.True(accessValidation.Principal.IsInRole("Admin"));
        Assert.True(accessValidation.Principal.IsInRole("User"));
        Assert.Equal("acme", accessValidation.Principal.FindFirst("tenant_id")?.Value);
        Assert.Contains(accessValidation.Principal.Claims, c => c.Type == JwtRegisteredClaimNames.Iat);
        Assert.Contains(accessValidation.Principal.Claims, c => c.Type == JwtRegisteredClaimNames.Nbf);
        Assert.Contains(accessValidation.Principal.Claims, c => c.Type == JwtRegisteredClaimNames.Exp);

        var refreshValidation = await service.ValidateRefreshTokenAsync(pair.RefreshToken);
        Assert.True(refreshValidation.IsValid);
        Assert.Equal(userId, refreshValidation.UserId);
        Assert.Equal(pair.RefreshTokenId, refreshValidation.TokenId);
    }

    [Fact]
    public void GenerateTokens_EmptyUserId_ThrowsArgumentException()
    {
        var (service, _, _) = CreateService();
        using var _ = service;

        Assert.Throws<ArgumentException>(() => service.GenerateTokens(Guid.Empty, "a@b.test", "User"));
    }

    [Fact]
    public async Task ValidateTokens_DeterministicFakeTimeProvider_EnforcesLifetimeAndClockSkew()
    {
        var (service, timeProvider, _) = CreateService();
        using var _ = service;

        var pair = service.GenerateTokens(Guid.NewGuid(), "alice@example.test", "User");

        // Just before expiration + clock skew (15m + 20s < 15m + 30s) -> still valid
        timeProvider.Advance(TimeSpan.FromMinutes(15) + TimeSpan.FromSeconds(20));
        var stillValid = await service.ValidateAccessTokenAsync(pair.AccessToken);
        Assert.True(stillValid.IsValid);

        // Past expiration + clock skew (15m + 31s) -> expired, but refresh token still valid
        timeProvider.Advance(TimeSpan.FromSeconds(11));
        var accessExpired = await service.ValidateAccessTokenAsync(pair.AccessToken);
        Assert.False(accessExpired.IsValid);
        Assert.Null(accessExpired.UserId);

        var refreshStillValid = await service.ValidateRefreshTokenAsync(pair.RefreshToken);
        Assert.True(refreshStillValid.IsValid);

        // Advance past 7 days + 30s -> refresh token must be rejected (CRIT-01 regression)
        timeProvider.Advance(TimeSpan.FromDays(7));
        var refreshExpired = await service.ValidateRefreshTokenAsync(pair.RefreshToken);
        Assert.False(refreshExpired.IsValid);
        Assert.Null(refreshExpired.UserId);
    }

    [Fact]
    public async Task KeyRotation_PreviousSigningKeys_ValidatesOlderTokensAndSignsWithNewKey()
    {
        var (service, _, monitor) = CreateService();
        using var _ = service;

        var userId = Guid.NewGuid();
        var oldPair = service.GenerateTokens(userId, "alice@example.test", "User");

        var rotatedOptions = new JwtSecurityOptions
        {
            SecretKey = SecondarySecret,
            SigningKeyId = "key-v2",
            Issuer = "https://auth.example.test",
            Audience = "https://api.example.test",
            AccessTokenExpirationMinutes = 15,
            RefreshTokenExpirationDays = 7,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
        rotatedOptions.PreviousSigningKeys.Add(new JwtValidationKey
        {
            KeyId = "key-v1",
            SecretKey = PrimarySecret
        });

        monitor.Update(rotatedOptions);

        var oldAccessResult = await service.ValidateAccessTokenAsync(oldPair.AccessToken);
        var oldRefreshResult = await service.ValidateRefreshTokenAsync(oldPair.RefreshToken);
        Assert.True(oldAccessResult.IsValid);
        Assert.True(oldRefreshResult.IsValid);

        var newPair = service.GenerateTokens(userId, "alice@example.test", "User");
        var handler = new JsonWebTokenHandler { MapInboundClaims = false };
        Assert.Equal("key-v2", handler.ReadJsonWebToken(newPair.AccessToken).Kid);
        Assert.True((await service.ValidateAccessTokenAsync(newPair.AccessToken)).IsValid);
    }

    [Fact]
    public async Task ValidateAccessToken_RejectsAlgorithmNoneAndAlgorithmConfusion()
    {
        var (service, timeProvider, _) = CreateService();
        using var _ = service;

        // 1. alg: none unsigned JWT
        var now = timeProvider.GetUtcNow();
        var headerNone = Base64UrlEncoder.Encode("""{"alg":"none","typ":"at+jwt"}""");
        var payloadJson = $$"""{"sub":"{{Guid.NewGuid()}}","jti":"{{Guid.NewGuid()}}","token_type":"access","iss":"https://auth.example.test","aud":"https://api.example.test","iat":{{now.ToUnixTimeSeconds()}},"nbf":{{now.ToUnixTimeSeconds()}},"exp":{{now.AddMinutes(15).ToUnixTimeSeconds()}}}""";
        var payloadEncoded = Base64UrlEncoder.Encode(payloadJson);
        var unsignedJwt = $"{headerNone}.{payloadEncoded}.";

        var noneResult = await service.ValidateAccessTokenAsync(unsignedJwt);
        Assert.False(noneResult.IsValid);

        // 2. Validly signed HS512 JWT with same key when HS256 is pinned
        var hs512Handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
        var hs512Key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(PrimarySecret));
        var hs512Jwt = hs512Handler.CreateToken(new SecurityTokenDescriptor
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
            SigningCredentials = new SigningCredentials(hs512Key, SecurityAlgorithms.HmacSha512),
            TokenType = "at+jwt"
        });

        var hs512Result = await service.ValidateAccessTokenAsync(hs512Jwt);
        Assert.False(hs512Result.IsValid);
    }

    [Fact]
    public async Task ValidateTokens_RejectsCrossTokenTypeUsage()
    {
        var (service, _, _) = CreateService();
        using var _ = service;

        var pair = service.GenerateTokens(Guid.NewGuid(), "alice@example.test", "User");

        var refreshAsAccess = await service.ValidateAccessTokenAsync(pair.RefreshToken);
        var accessAsRefresh = await service.ValidateRefreshTokenAsync(pair.AccessToken);

        Assert.False(refreshAsAccess.IsValid);
        Assert.False(accessAsRefresh.IsValid);
    }

    [Fact]
    public void RefreshTokenHash_AndVerify_ConstantTimeMatch()
    {
        var (service, _, _) = CreateService();
        using var _ = service;

        var pair = service.GenerateTokens(Guid.NewGuid(), "alice@example.test", "User");
        var digest = service.HashRefreshToken(pair.RefreshToken);

        Assert.True(service.VerifyRefreshTokenHash(pair.RefreshToken, digest));
        Assert.False(service.VerifyRefreshTokenHash(pair.RefreshToken + "x", digest));
        Assert.False(service.VerifyRefreshTokenHash(pair.RefreshToken, "invalid-base64!"));
        Assert.False(service.VerifyRefreshTokenHash(string.Empty, digest));
        Assert.False(service.VerifyRefreshTokenHash(pair.RefreshToken, string.Empty));
    }

    private sealed class TestOptionsMonitor<T>(T currentValue) : IOptionsMonitor<T>
    {
        private readonly List<Action<T, string?>> _listeners = [];
        private T _currentValue = currentValue;

        public T CurrentValue => _currentValue;

        public T Get(string? name) => _currentValue;

        public IDisposable OnChange(Action<T, string?> listener)
        {
            _listeners.Add(listener);
            return new Subscription(_listeners, listener);
        }

        public void Update(T newValue)
        {
            _currentValue = newValue;
            foreach (var listener in _listeners.ToArray())
            {
                listener(newValue, Options.DefaultName);
            }
        }

        private sealed class Subscription(List<Action<T, string?>> listeners, Action<T, string?> listener) : IDisposable
        {
            public void Dispose() => listeners.Remove(listener);
        }
    }
}
