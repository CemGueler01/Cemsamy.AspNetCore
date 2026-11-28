using System.Diagnostics.CodeAnalysis;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Configuration options for the token revocation module.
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
    /// <value>Defaults to <see cref="TokenRevocationProvider.InMemory"/>.</value>
    public TokenRevocationProvider Provider { get; set; } = TokenRevocationProvider.InMemory;

    /// <summary>
    /// Gets or sets the failure handling policy when Redis operations fail in Redis or Hybrid mode.
    /// </summary>
    /// <value>Defaults to <see cref="TokenRevocationFailureMode.FailClosed"/>.</value>
    [SuppressMessage(
        "Performance",
        "CA1805:Do not initialize unnecessarily",
        Justification = "Explicit FailClosed default required by TRK-R02-FAIL-CLOSED-DEFAULT contract.")]
    public TokenRevocationFailureMode FailureMode { get; set; } = TokenRevocationFailureMode.FailClosed;

    /// <summary>
    /// Gets or sets the Redis connection string used by Redis and Hybrid providers when
    /// <see cref="UseExistingConnectionMultiplexer"/> is <see langword="false"/>.
    /// </summary>
    public string? RedisConnectionString { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether to resolve an existing host-registered
    /// <c>StackExchange.Redis.IConnectionMultiplexer</c> from dependency injection instead of creating one.
    /// </summary>
    /// <value>Defaults to <see langword="false"/>.</value>
    public bool UseExistingConnectionMultiplexer { get; set; }

    /// <summary>
    /// Gets or sets the single unified key prefix applied to hashed revocation keys in memory and Redis.
    /// </summary>
    /// <value>Defaults to <c>"token-revocation:blacklist:"</c>.</value>
    public string KeyPrefix { get; set; } = "token-revocation:blacklist:";

    /// <summary>
    /// Gets or sets an optional secret key for HMAC-SHA256 token hashing.
    /// When <see langword="null"/>, unkeyed SHA-256 is used.
    /// </summary>
    public string? HashKey { get; set; }

    /// <summary>
    /// Gets or sets the maximum number of entries permitted in the in-memory revocation store or Hybrid L1 cache.
    /// </summary>
    /// <value>Defaults to <c>100,000</c>.</value>
    public int MaxInMemoryEntries { get; set; } = 100_000;

    /// <summary>
    /// Gets or sets the minimum interval between throttled background sweeps of expired in-memory entries.
    /// </summary>
    /// <value>Defaults to 1 minute.</value>
    public TimeSpan InMemoryCleanupInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Gets or sets the maximum permitted time-to-live for any single revocation entry.
    /// </summary>
    /// <value>Defaults to 30 days.</value>
    public TimeSpan MaxEntryTtl { get; set; } = TimeSpan.FromDays(30);

    /// <summary>
    /// Gets or sets an optional clock skew buffer added to token revocation durations.
    /// </summary>
    /// <value>Defaults to <see cref="TimeSpan.Zero"/>.</value>
    public TimeSpan ClockSkewBuffer { get; set; }

    /// <summary>
    /// Gets or sets the maximum time-to-live for entries stored or backfilled in the Hybrid L1 in-memory cache.
    /// </summary>
    /// <value>Defaults to 15 minutes.</value>
    public TimeSpan HybridL1MaxTtl { get; set; } = TimeSpan.FromMinutes(15);
}
