namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Configuration for JWT token issuance and validation.
/// </summary>
public sealed class JwtSecurityOptions
{
    public const string SectionName = "Jwt";

    public string SecretKey { get; set; } = "YOUR_KEY_HERE_MIN_32_CHARS";

    public string Issuer { get; set; } = "YourApplication";

    public string Audience { get; set; } = "YourApplicationClient";

    public int AccessTokenExpirationMinutes { get; set; } = 60;

    public int RefreshTokenExpirationDays { get; set; } = 7;
}
