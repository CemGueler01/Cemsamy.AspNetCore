namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Defines the behavior when <c>HttpContext.Connection.RemoteIpAddress</c> is <see langword="null"/>
/// and no authenticated user partition applies.
/// </summary>
public enum MissingClientIpBehavior
{
    /// <summary>
    /// Route requests without a remote IP address to a single namespaced shared fallback partition
    /// (<c>fallback:unknown</c>).
    /// </summary>
    UseSharedFallbackPartition = 0,

    /// <summary>
    /// Reject requests without a remote IP address immediately with HTTP 429 (fail-closed).
    /// </summary>
    FailClosed = 1
}
