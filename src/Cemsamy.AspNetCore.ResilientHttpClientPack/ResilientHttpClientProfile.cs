namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Built-in resilience profiles for <see cref="ResilientHttpClientOptions"/>.
/// </summary>
public enum ResilientHttpClientProfile
{
    /// <summary>
    /// Balanced resilience profile for general external API integrations (30s total timeout, 10s attempt timeout, 3 retries).
    /// </summary>
    Standard = 0,

    /// <summary>
    /// Low-latency profile for external authentication and identity providers (10s total timeout, 3s attempt timeout, safe-methods-only retry).
    /// </summary>
    FastFail = 1,

    /// <summary>
    /// Extended timeout profile for background jobs and long-running batch integrations (120s total timeout, 30s attempt timeout, 4 retries).
    /// </summary>
    BackgroundJob = 2
}
