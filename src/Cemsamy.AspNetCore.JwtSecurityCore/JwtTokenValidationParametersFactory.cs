using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

internal sealed class JwtTokenValidationParametersFactory : IDisposable
{
    internal const string AccessTokenMediaType = "at+jwt";
    internal const string RefreshTokenMediaType = "rt+jwt";
    internal const string AccessTokenTypeClaimValue = "access";
    internal const string RefreshTokenTypeClaimValue = "refresh";
    internal const string TokenTypeClaimName = "token_type";
    internal const string RoleClaimName = "role";

    private static readonly byte[] RefreshKeyHkdfInfo =
        "Cemsamy.AspNetCore.JwtSecurityCore:refresh-token-signing:v2"u8.ToArray();

    private readonly IOptionsMonitor<JwtSecurityOptions> _optionsMonitor;
    private readonly TimeProvider _timeProvider;
    private readonly IDisposable? _changeSubscription;
    private KeyMaterialSnapshot _snapshot;

    internal JwtTokenValidationParametersFactory(
        IOptionsMonitor<JwtSecurityOptions> optionsMonitor,
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(optionsMonitor);
        ArgumentNullException.ThrowIfNull(timeProvider);

        _optionsMonitor = optionsMonitor;
        _timeProvider = timeProvider;
        _snapshot = BuildSnapshot(optionsMonitor.CurrentValue);
        _changeSubscription = optionsMonitor.OnChange(options =>
        {
            Volatile.Write(ref _snapshot, BuildSnapshot(options));
        });
    }

    internal JwtSecurityOptions CurrentOptions => _optionsMonitor.CurrentValue;

    internal KeyMaterialSnapshot GetCurrentSnapshot() => Volatile.Read(ref _snapshot);

    internal TokenValidationParameters CreateAccessTokenValidationParameters()
    {
        var options = _optionsMonitor.CurrentValue;
        var snapshot = Volatile.Read(ref _snapshot);

        return new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = options.Issuer,
            ValidateAudience = true,
            ValidAudience = options.Audience,
            ValidateLifetime = true,
            LifetimeValidator = ValidateLifetime,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = snapshot.AccessValidationKeys,
            ValidAlgorithms = [options.SigningAlgorithm],
            ValidTypes = options.EnforceExplicitTokenTypes ? [AccessTokenMediaType] : null,
            ClockSkew = options.ClockSkew,
            NameClaimType = options.MapInboundClaims ? ClaimTypes.NameIdentifier : JwtRegisteredClaimNames.Sub,
            RoleClaimType = options.MapInboundClaims ? ClaimTypes.Role : RoleClaimName
        };
    }

    internal TokenValidationParameters CreateRefreshTokenValidationParameters()
    {
        var options = _optionsMonitor.CurrentValue;
        var snapshot = Volatile.Read(ref _snapshot);

        return new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = options.Issuer,
            ValidateAudience = true,
            ValidAudience = GetEffectiveRefreshAudience(options),
            ValidateLifetime = true,
            LifetimeValidator = ValidateLifetime,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = snapshot.RefreshValidationKeys,
            ValidAlgorithms = [options.SigningAlgorithm],
            ValidTypes = options.EnforceExplicitTokenTypes ? [RefreshTokenMediaType] : null,
            ClockSkew = options.ClockSkew,
            NameClaimType = options.MapInboundClaims ? ClaimTypes.NameIdentifier : JwtRegisteredClaimNames.Sub,
            RoleClaimType = options.MapInboundClaims ? ClaimTypes.Role : RoleClaimName
        };
    }

    internal bool ValidateLifetime(
        DateTime? notBefore,
        DateTime? expires,
        SecurityToken securityToken,
        TokenValidationParameters validationParameters)
    {
        if (!expires.HasValue)
        {
            return false;
        }

        var utcNow = _timeProvider.GetUtcNow().UtcDateTime;
        var skew = validationParameters.ClockSkew;

        if (notBefore.HasValue && notBefore.Value > expires.Value)
        {
            return false;
        }

        if (notBefore.HasValue && notBefore.Value > utcNow + skew)
        {
            return false;
        }

        if (expires.Value + skew <= utcNow)
        {
            return false;
        }

        return true;
    }

    internal static string GetEffectiveRefreshAudience(JwtSecurityOptions options) =>
        string.IsNullOrWhiteSpace(options.RefreshTokenAudience)
            ? $"{options.Audience}-refresh"
            : options.RefreshTokenAudience;

    public void Dispose()
    {
        _changeSubscription?.Dispose();
    }

    private static KeyMaterialSnapshot BuildSnapshot(JwtSecurityOptions options)
    {
        var algorithm = string.IsNullOrWhiteSpace(options.SigningAlgorithm)
            ? SecurityAlgorithms.HmacSha256
            : options.SigningAlgorithm;

        var keyLengthBytes = JwtSecurityOptionsValidator.TryGetRequiredKeyBytes(algorithm, out var req)
            ? req
            : 32;

        var keyId = string.IsNullOrWhiteSpace(options.SigningKeyId) ? null : options.SigningKeyId;

        var accessKeyBytes = Encoding.UTF8.GetBytes(options.SecretKey ?? string.Empty);
        var accessSigningKey = new SymmetricSecurityKey(accessKeyBytes) { KeyId = keyId };

        var accessValidationKeys = new List<SecurityKey>(1 + options.PreviousSigningKeys.Count)
        {
            accessSigningKey
        };

        var hasExplicitRefreshSecret = !string.IsNullOrEmpty(options.RefreshTokenSecretKey);
        var refreshSigningKey = hasExplicitRefreshSecret
            ? new SymmetricSecurityKey(Encoding.UTF8.GetBytes(options.RefreshTokenSecretKey!)) { KeyId = keyId }
            : DeriveRefreshSigningKey(accessKeyBytes, keyId, options.Issuer, options.Audience, keyLengthBytes);

        var refreshValidationKeys = new List<SecurityKey>(1 + options.PreviousSigningKeys.Count)
        {
            refreshSigningKey
        };

        foreach (var previous in options.PreviousSigningKeys)
        {
            if (previous is null || string.IsNullOrEmpty(previous.SecretKey))
            {
                continue;
            }

            var prevKeyId = string.IsNullOrWhiteSpace(previous.KeyId) ? null : previous.KeyId;
            var prevBytes = Encoding.UTF8.GetBytes(previous.SecretKey);
            accessValidationKeys.Add(new SymmetricSecurityKey(prevBytes) { KeyId = prevKeyId });

            if (!hasExplicitRefreshSecret)
            {
                refreshValidationKeys.Add(
                    DeriveRefreshSigningKey(prevBytes, prevKeyId, options.Issuer, options.Audience, keyLengthBytes));
            }
        }

        return new KeyMaterialSnapshot(
            new SigningCredentials(accessSigningKey, algorithm),
            new SigningCredentials(refreshSigningKey, algorithm),
            accessValidationKeys,
            refreshValidationKeys);
    }

    private static SymmetricSecurityKey DeriveRefreshSigningKey(
        byte[] accessKeyBytes,
        string? keyId,
        string issuer,
        string audience,
        int outputLengthBytes)
    {
        if (accessKeyBytes.Length == 0)
        {
            return new SymmetricSecurityKey([]) { KeyId = keyId };
        }

        var salt = Encoding.UTF8.GetBytes($"{issuer}|{audience}");
        var derived = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            accessKeyBytes,
            outputLengthBytes,
            salt,
            RefreshKeyHkdfInfo);

        return new SymmetricSecurityKey(derived) { KeyId = keyId };
    }

    internal sealed record KeyMaterialSnapshot(
        SigningCredentials AccessSigningCredentials,
        SigningCredentials RefreshSigningCredentials,
        IReadOnlyList<SecurityKey> AccessValidationKeys,
        IReadOnlyList<SecurityKey> RefreshValidationKeys);
}
