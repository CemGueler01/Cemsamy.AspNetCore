namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Public policy names exposed by the rate-limiting pack.
/// </summary>
public static class RateLimitingPolicyNames
{
    /// <summary>
    /// Rate-limiting policy name for authentication endpoints.
    /// </summary>
    public const string Auth = "auth";

    /// <summary>
    /// Rate-limiting policy name for password-reset endpoints.
    /// </summary>
    public const string PasswordReset = "password-reset";

    /// <summary>
    /// Rate-limiting policy name for general API endpoints.
    /// </summary>
    public const string Api = "api";
}
