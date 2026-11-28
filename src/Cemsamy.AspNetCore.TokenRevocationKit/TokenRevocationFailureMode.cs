namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Defines how Redis and Hybrid revocation stores behave when Redis is unreachable or fails.
/// </summary>
public enum TokenRevocationFailureMode
{
    /// <summary>
    /// Treats tokens as revoked (returns <see langword="true"/>) on read failures and throws
    /// <see cref="TokenRevocationStoreException"/> on write failures to prevent split-brain bypasses.
    /// </summary>
    FailClosed = 0,

    /// <summary>
    /// Logs the error and allows tokens through on read failures (returns <see langword="false"/>)
    /// and ignores write failures. Use only when availability is prioritized over revocation enforcement.
    /// </summary>
    FailOpen = 1,

    /// <summary>
    /// Throws <see cref="TokenRevocationStoreException"/> on both read and write store failures
    /// so HTTP middleware can emit <c>503 Service Unavailable</c>.
    /// </summary>
    Throw = 2
}
