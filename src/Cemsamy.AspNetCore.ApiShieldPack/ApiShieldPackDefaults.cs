namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Public constants and defaults used by <c>Cemsamy.AspNetCore.ApiShieldPack</c>.
/// </summary>
public static class ApiShieldPackDefaults
{
    /// <summary>
    /// Default configuration section name for API shield settings.
    /// </summary>
    public const string ConfigurationSectionName = "ApiShield";

    /// <summary>
    /// Name of the CORS policy registered by the API shield package.
    /// </summary>
    public const string CorsPolicyName = "Cemsamy.AspNetCore.ApiShieldPack.Cors";

    /// <summary>
    /// Default RFC 9110 problem type URI for HTTP 400 validation errors.
    /// </summary>
    public const string DefaultValidationProblemType = "https://tools.ietf.org/html/rfc9110#section-15.5.1";
}
