namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Backing store strategy for token revocation.
/// </summary>
public enum TokenRevocationProvider
{
    /// <summary>
    /// Stores revoked tokens in process memory.
    /// </summary>
    InMemory,

    /// <summary>
    /// Stores revoked tokens in Redis.
    /// </summary>
    Redis,

    /// <summary>
    /// Combines in-memory lookup with Redis persistence.
    /// </summary>
    Hybrid
}
