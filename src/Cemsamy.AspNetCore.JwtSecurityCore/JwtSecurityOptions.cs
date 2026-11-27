namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Configuration for JWT token issuance and validation.
/// </summary>
public sealed class JwtSecurityOptions
{
    /// <summary>
    /// Default configuration section name for JWT settings.
    /// </summary>
    public const string SectionName = "Jwt";

    /// <summary>
    /// Gets or sets the symmetric signing secret key.
    /// </summary>
    public string SecretKey { get; set; } = "YOUR_KEY_HERE_MIN_32_CHARS";

    /// <summary>
    /// Gets or sets the expected token issuer.
    /// </summary>
    public string Issuer { get; set; } = "YourApplication";

    /// <summary>
    /// Gets or sets the expected token audience.
    /// </summary>
    public string Audience { get; set; } = "YourApplicationClient";

    /// <summary>
    /// Gets or sets the access token lifetime in minutes.
    /// </summary>
    public int AccessTokenExpirationMinutes { get; set; } = 60;

    /// <summary>
    /// Gets or sets the refresh token lifetime in days.
    /// </summary>
    public int RefreshTokenExpirationDays { get; set; } = 7;
}
