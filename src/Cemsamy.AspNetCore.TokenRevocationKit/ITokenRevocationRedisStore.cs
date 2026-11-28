namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Represents the result of querying a token revocation entry from Redis.
/// </summary>
/// <param name="Found"><see langword="true"/> if an active revocation entry was found; otherwise, <see langword="false"/>.</param>
/// <param name="ExpiresAtUnixMilliseconds">
/// The stored UTC expiration timestamp in Unix milliseconds, or <c>0</c> if not found or unavailable.
/// </param>
public readonly record struct TokenRevocationLookupResult(bool Found, long ExpiresAtUnixMilliseconds);

/// <summary>
/// Testable abstraction over Redis operations used by <see cref="RedisTokenBlacklistService"/>
/// and <see cref="HybridTokenBlacklistService"/>.
/// </summary>
public interface ITokenRevocationRedisStore
{
    /// <summary>
    /// Stores or monotonically extends a token revocation entry in Redis, preserving the greater expiration timestamp.
    /// </summary>
    /// <param name="key">The prefixed hashed revocation key.</param>
    /// <param name="expiresAtUnixMilliseconds">The UTC expiration timestamp in Unix milliseconds.</param>
    /// <param name="ttl">The time-to-live duration for the Redis key.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task SetRevocationAsync(
        string key,
        long expiresAtUnixMilliseconds,
        TimeSpan ttl,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Attempts to retrieve an active token revocation entry from Redis.
    /// </summary>
    /// <param name="key">The prefixed hashed revocation key.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A <see cref="TokenRevocationLookupResult"/> describing whether the entry exists and when it expires.</returns>
    Task<TokenRevocationLookupResult> TryGetRevocationAsync(
        string key,
        CancellationToken cancellationToken = default);
}
