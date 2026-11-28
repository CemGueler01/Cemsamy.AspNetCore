using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Singleton JWT issuance and validation service backed by <see cref="JsonWebTokenHandler"/>,
/// <see cref="TimeProvider"/>, and <see cref="IOptionsMonitor{JwtSecurityOptions}"/>.
/// </summary>
public sealed partial class JwtTokenService : IJwtTokenService, IDisposable
{
    private static readonly HashSet<string> ReservedClaimTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        JwtRegisteredClaimNames.Sub,
        JwtRegisteredClaimNames.Jti,
        JwtRegisteredClaimNames.Iat,
        JwtRegisteredClaimNames.Nbf,
        JwtRegisteredClaimNames.Exp,
        JwtRegisteredClaimNames.Iss,
        JwtRegisteredClaimNames.Aud,
        JwtTokenValidationParametersFactory.TokenTypeClaimName
    };

    private readonly JwtTokenValidationParametersFactory _validationFactory;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<JwtTokenService>? _logger;
    private readonly bool _ownsFactory;
    private readonly JsonWebTokenHandler _unmappedHandler = new()
    {
        SetDefaultTimesOnTokenCreation = false,
        MapInboundClaims = false
    };

    private readonly JsonWebTokenHandler _mappedHandler = new()
    {
        SetDefaultTimesOnTokenCreation = false,
        MapInboundClaims = true
    };

    /// <summary>
    /// Initializes a new instance of the <see cref="JwtTokenService"/> class.
    /// </summary>
    /// <param name="optionsMonitor">The monitored JWT security options.</param>
    /// <param name="timeProvider">The time provider for deterministic token timestamps and lifetime checks.</param>
    /// <param name="logger">An optional logger for validation diagnostics.</param>
    public JwtTokenService(
        IOptionsMonitor<JwtSecurityOptions> optionsMonitor,
        TimeProvider timeProvider,
        ILogger<JwtTokenService>? logger = null)
        : this(new JwtTokenValidationParametersFactory(optionsMonitor, timeProvider), timeProvider, logger, ownsFactory: true)
    {
    }

    internal JwtTokenService(
        JwtTokenValidationParametersFactory validationFactory,
        TimeProvider timeProvider,
        ILogger<JwtTokenService>? logger = null,
        bool ownsFactory = false)
    {
        _validationFactory = validationFactory ?? throw new ArgumentNullException(nameof(validationFactory));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger;
        _ownsFactory = ownsFactory;
    }

    /// <inheritdoc />
    public JwtTokenPair GenerateTokens(
        Guid userId,
        string email,
        string role,
        IEnumerable<Claim>? additionalClaims = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(role);
        return GenerateTokens(userId, email, [role], additionalClaims);
    }

    /// <inheritdoc />
    public JwtTokenPair GenerateTokens(
        Guid userId,
        string email,
        IEnumerable<string> roles,
        IEnumerable<Claim>? additionalClaims = null)
    {
        if (userId == Guid.Empty)
        {
            throw new ArgumentException("User identifier must not be empty.", nameof(userId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(email);
        ArgumentNullException.ThrowIfNull(roles);

        var materializedRoles = new List<string>();
        foreach (var role in roles)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(role);
            materializedRoles.Add(role);
        }

        var options = _validationFactory.CurrentOptions;
        var snapshot = _validationFactory.GetCurrentSnapshot();
        var now = _timeProvider.GetUtcNow();
        var accessExpires = now.AddMinutes(options.AccessTokenExpirationMinutes);
        var refreshExpires = now.AddDays(options.RefreshTokenExpirationDays);

        var accessTokenId = Guid.NewGuid().ToString("D");
        var refreshTokenId = Guid.NewGuid().ToString("D");
        var subjectId = userId.ToString("D");

        var accessClaims = new List<Claim>(4 + materializedRoles.Count)
        {
            new(JwtRegisteredClaimNames.Sub, subjectId),
            new(JwtRegisteredClaimNames.Email, email),
            new(JwtRegisteredClaimNames.Jti, accessTokenId),
            new(JwtTokenValidationParametersFactory.TokenTypeClaimName, JwtTokenValidationParametersFactory.AccessTokenTypeClaimValue)
        };

        foreach (var role in materializedRoles)
        {
            accessClaims.Add(new Claim(JwtTokenValidationParametersFactory.RoleClaimName, role));
        }

        if (additionalClaims is not null)
        {
            foreach (var claim in additionalClaims)
            {
                if (claim is not null && !ReservedClaimTypes.Contains(claim.Type))
                {
                    accessClaims.Add(claim);
                }
            }
        }

        var refreshClaims = new Claim[]
        {
            new(JwtRegisteredClaimNames.Sub, subjectId),
            new(JwtRegisteredClaimNames.Jti, refreshTokenId),
            new(JwtTokenValidationParametersFactory.TokenTypeClaimName, JwtTokenValidationParametersFactory.RefreshTokenTypeClaimValue)
        };

        var handler = GetHandler(options);

        var accessDescriptor = new SecurityTokenDescriptor
        {
            Issuer = options.Issuer,
            Audience = options.Audience,
            Subject = new ClaimsIdentity(accessClaims),
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = accessExpires.UtcDateTime,
            SigningCredentials = snapshot.AccessSigningCredentials,
            TokenType = JwtTokenValidationParametersFactory.AccessTokenMediaType
        };

        var refreshDescriptor = new SecurityTokenDescriptor
        {
            Issuer = options.Issuer,
            Audience = JwtTokenValidationParametersFactory.GetEffectiveRefreshAudience(options),
            Subject = new ClaimsIdentity(refreshClaims),
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = refreshExpires.UtcDateTime,
            SigningCredentials = snapshot.RefreshSigningCredentials,
            TokenType = JwtTokenValidationParametersFactory.RefreshTokenMediaType
        };

        var accessToken = handler.CreateToken(accessDescriptor);
        var refreshToken = handler.CreateToken(refreshDescriptor);

        return new JwtTokenPair(
            accessToken,
            refreshToken,
            accessTokenId,
            refreshTokenId,
            accessExpires,
            refreshExpires);
    }

    /// <inheritdoc />
    public Task<JwtTokenValidationResult> ValidateAccessTokenAsync(
        string token,
        CancellationToken cancellationToken = default)
    {
        return ValidateTokenCoreAsync(
            token,
            _validationFactory.CreateAccessTokenValidationParameters(),
            JwtTokenValidationParametersFactory.AccessTokenTypeClaimValue,
            cancellationToken);
    }

    /// <inheritdoc />
    public Task<JwtTokenValidationResult> ValidateRefreshTokenAsync(
        string refreshToken,
        CancellationToken cancellationToken = default)
    {
        return ValidateTokenCoreAsync(
            refreshToken,
            _validationFactory.CreateRefreshTokenValidationParameters(),
            JwtTokenValidationParametersFactory.RefreshTokenTypeClaimValue,
            cancellationToken);
    }

    /// <inheritdoc />
    public string HashRefreshToken(string refreshToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(refreshToken);

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken), digest);
        return Convert.ToBase64String(digest);
    }

    /// <inheritdoc />
    public bool VerifyRefreshTokenHash(string refreshToken, string expectedHash)
    {
        if (string.IsNullOrWhiteSpace(refreshToken) || string.IsNullOrWhiteSpace(expectedHash))
        {
            return false;
        }

        Span<byte> expectedBytes = stackalloc byte[SHA256.HashSizeInBytes];
        var scratchBuffer = new byte[expectedHash.Length];
        if (!Convert.TryFromBase64String(expectedHash, scratchBuffer, out var bytesWritten) ||
            bytesWritten != SHA256.HashSizeInBytes)
        {
            return false;
        }

        scratchBuffer.AsSpan(0, SHA256.HashSizeInBytes).CopyTo(expectedBytes);

        Span<byte> actualBytes = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken), actualBytes);

        return CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_ownsFactory)
        {
            _validationFactory.Dispose();
        }
    }

    private async Task<JwtTokenValidationResult> ValidateTokenCoreAsync(
        string token,
        TokenValidationParameters validationParameters,
        string expectedTokenTypeClaim,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(token))
        {
            return JwtTokenValidationResult.Failure("Token must not be null or empty.");
        }

        var handler = GetHandler(_validationFactory.CurrentOptions);

        try
        {
            var result = await handler.ValidateTokenAsync(token, validationParameters).ConfigureAwait(false);
            if (!result.IsValid || result.ClaimsIdentity is null)
            {
                var reason = result.Exception?.Message ?? "Token validation failed.";
                if (_logger is not null)
                {
                    LogTokenValidationFailed(_logger, expectedTokenTypeClaim, reason, result.Exception);
                }

                return JwtTokenValidationResult.Failure(reason);
            }

            var tokenTypeClaim = result.ClaimsIdentity.FindFirst(JwtTokenValidationParametersFactory.TokenTypeClaimName)?.Value;
            if (!string.Equals(tokenTypeClaim, expectedTokenTypeClaim, StringComparison.Ordinal))
            {
                var reason = $"Invalid token_type claim. Expected '{expectedTokenTypeClaim}'.";
                if (_logger is not null)
                {
                    LogTokenValidationFailed(_logger, expectedTokenTypeClaim, reason, null);
                }

                return JwtTokenValidationResult.Failure(reason);
            }

            var subValue =
                result.ClaimsIdentity.FindFirst(JwtRegisteredClaimNames.Sub)?.Value ??
                result.ClaimsIdentity.FindFirst(ClaimTypes.NameIdentifier)?.Value;

            if (!Guid.TryParse(subValue, out var userId) || userId == Guid.Empty)
            {
                return JwtTokenValidationResult.Failure("Token is missing a valid non-empty subject identifier.");
            }

            var tokenId = result.ClaimsIdentity.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
            if (string.IsNullOrWhiteSpace(tokenId))
            {
                return JwtTokenValidationResult.Failure("Token is missing a valid jti identifier.");
            }

            DateTimeOffset? expiresAtUtc = result.SecurityToken is not null
                ? new DateTimeOffset(DateTime.SpecifyKind(result.SecurityToken.ValidTo, DateTimeKind.Utc))
                : null;

            return new JwtTokenValidationResult(
                true,
                userId,
                tokenId,
                expiresAtUtc,
                new ClaimsPrincipal(result.ClaimsIdentity),
                null);
        }
        catch (SecurityTokenException ex)
        {
            if (_logger is not null)
            {
                LogTokenValidationFailed(_logger, expectedTokenTypeClaim, ex.Message, ex);
            }

            return JwtTokenValidationResult.Failure(ex.Message);
        }
        catch (ArgumentException ex)
        {
            if (_logger is not null)
            {
                LogTokenValidationFailed(_logger, expectedTokenTypeClaim, ex.Message, ex);
            }

            return JwtTokenValidationResult.Failure(ex.Message);
        }
    }

    private JsonWebTokenHandler GetHandler(JwtSecurityOptions options) =>
        options.MapInboundClaims ? _mappedHandler : _unmappedHandler;

    [LoggerMessage(
        EventId = 2101,
        Level = LogLevel.Debug,
        Message = "JWT validation failed for expected token_type '{ExpectedTokenType}': {Reason}")]
    private static partial void LogTokenValidationFailed(
        ILogger logger,
        string expectedTokenType,
        string reason,
        Exception? exception);
}
