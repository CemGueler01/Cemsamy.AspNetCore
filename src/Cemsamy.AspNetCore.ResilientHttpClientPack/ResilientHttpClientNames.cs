namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Default named HTTP clients registered by the package.
/// </summary>
public static class ResilientHttpClientNames
{
    /// <summary>
    /// Named HTTP client for external authentication calls.
    /// </summary>
    public const string ExternalAuth = "ExternalAuth";

    /// <summary>
    /// Named HTTP client for general external API calls.
    /// </summary>
    public const string ExternalApi = "ExternalApi";
}
