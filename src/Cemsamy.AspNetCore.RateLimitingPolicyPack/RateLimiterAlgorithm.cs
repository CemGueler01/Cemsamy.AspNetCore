namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Supported rate-limiting algorithms for policies configured by <see cref="RateLimitingPolicyPackOptions"/>.
/// </summary>
public enum RateLimiterAlgorithm
{
    /// <summary>
    /// Sliding window algorithm dividing each window into segments for smooth enforcement.
    /// </summary>
    SlidingWindow = 0,

    /// <summary>
    /// Fixed window algorithm resetting permit counts at fixed time intervals.
    /// </summary>
    FixedWindow = 1,

    /// <summary>
    /// Token bucket algorithm allowing bounded bursts replenished at a steady period.
    /// </summary>
    TokenBucket = 2
}
