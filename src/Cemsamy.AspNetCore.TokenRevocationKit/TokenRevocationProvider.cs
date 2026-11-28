namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Backing store strategy for token revocation.
/// </summary>
public enum TokenRevocationProvider
{
    /// <summary>
    /// Stores revoked tokens in process memory.
    /// </summary>
    InMemory = 0,

    /// <summary>
    /// Stores revoked tokens in Redis.
    /// </summary>
    Redis = 1,

    /// <summary>
    /// Combines a bounded in-memory L1 cache with Redis L2 persistence.
    /// </summary>
    Hybrid = 2
}
