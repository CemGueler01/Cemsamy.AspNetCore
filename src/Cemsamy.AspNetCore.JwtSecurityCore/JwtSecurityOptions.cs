using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Configuration options for JWT token issuance, validation, and ASP.NET Core bearer authentication.
/// </summary>
public sealed class JwtSecurityOptions
{
    /// <summary>
    /// Default configuration section name for JWT settings.
    /// </summary>
    public const string SectionName = "Jwt";

    /// <summary>
    /// Gets or sets the primary symmetric signing secret key.
    /// Must satisfy the minimum UTF-8 byte length for <see cref="SigningAlgorithm"/> (at least 32 bytes for HS256).
    /// </summary>
    public string SecretKey { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the optional key identifier (<c>kid</c>) emitted on newly signed tokens.
    /// </summary>
    public string? SigningKeyId { get; set; }

    /// <summary>
    /// Gets previous symmetric signing keys accepted during validation to support zero-downtime key rotation.
    /// </summary>
    public IList<JwtValidationKey> PreviousSigningKeys { get; } = [];

    /// <summary>
    /// Gets or sets an optional separate symmetric secret key used for signing and validating refresh tokens.
    /// When <see langword="null"/> or empty, a domain-separated key is derived from <see cref="SecretKey"/> via HKDF-SHA256.
    /// </summary>
    public string? RefreshTokenSecretKey { get; set; }

    /// <summary>
    /// Gets or sets the expected token issuer (<c>iss</c>).
    /// </summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the expected access token audience (<c>aud</c>).
    /// </summary>
    public string Audience { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the optional refresh token audience (<c>aud</c>).
    /// When <see langword="null"/> or whitespace, defaults to <c>{Audience}-refresh</c>.
    /// </summary>
    public string? RefreshTokenAudience { get; set; }

    /// <summary>
    /// Gets or sets the HMAC signing algorithm used for issuance and pinned during validation.
    /// Defaults to <see cref="SecurityAlgorithms.HmacSha256"/> (<c>HS256</c>).
    /// </summary>
    public string SigningAlgorithm { get; set; } = SecurityAlgorithms.HmacSha256;

    /// <summary>
    /// Gets or sets the access token lifetime in minutes.
    /// Defaults to <c>15</c> minutes.
    /// </summary>
    public int AccessTokenExpirationMinutes { get; set; } = 15;

    /// <summary>
    /// Gets or sets the refresh token lifetime in days.
    /// Defaults to <c>7</c> days.
    /// </summary>
    public int RefreshTokenExpirationDays { get; set; } = 7;

    /// <summary>
    /// Gets or sets the maximum allowed clock skew when validating token lifetimes.
    /// Defaults to <c>30</c> seconds.
    /// </summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets the ASP.NET Core authentication scheme name.
    /// Defaults to <see cref="JwtBearerDefaults.AuthenticationScheme"/> (<c>Bearer</c>).
    /// </summary>
    public string AuthenticationScheme { get; set; } = JwtBearerDefaults.AuthenticationScheme;

    /// <summary>
    /// Gets or sets a value indicating whether <see cref="AuthenticationScheme"/> should be configured as the default authentication and challenge scheme.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool ConfigureDefaultAuthenticationScheme { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether inbound JWT claim types are mapped to legacy WS-Federation URIs.
    /// Defaults to <see langword="false"/> so <c>sub</c>, <c>email</c>, and <c>role</c> claims are preserved cleanly.
    /// </summary>
    public bool MapInboundClaims { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether HTTPS is required when retrieving metadata from an authority.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool RequireHttpsMetadata { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether detailed token validation errors are included in <c>WWW-Authenticate</c> responses.
    /// Defaults to <see langword="false"/> to prevent information disclosure.
    /// </summary>
    public bool IncludeErrorDetails { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the bearer token is stored in <c>AuthenticationProperties</c> after successful validation.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool SaveToken { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether explicit RFC 9068 <c>typ</c> headers (<c>at+jwt</c> for access tokens and <c>rt+jwt</c> for refresh tokens) are enforced during validation.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool EnforceExplicitTokenTypes { get; set; } = true;
}
