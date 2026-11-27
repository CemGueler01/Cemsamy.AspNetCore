namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Configuration for the token revocation module.
/// </summary>
public sealed class TokenRevocationOptions
{
    /// <summary>
    /// Default configuration section name for token revocation settings.
    /// </summary>
    public const string SectionName = "TokenRevocation";

    /// <summary>
    /// Gets or sets the backing store provider for revoked tokens.
    /// </summary>
    public TokenRevocationProvider Provider { get; set; } = TokenRevocationProvider.InMemory;

    /// <summary>
    /// Gets or sets the Redis connection string used by Redis and Hybrid providers.
    /// </summary>
    public string? RedisConnectionString { get; set; }

    /// <summary>
    /// Gets or sets the Redis instance name prefix.
    /// </summary>
    public string RedisInstanceName { get; set; } = "token-revocation:";

    /// <summary>
    /// Gets or sets the cache key prefix for blacklisted token entries.
    /// </summary>
    public string CacheKeyPrefix { get; set; } = "token-revocation:blacklist:";
}
