namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Controls which HTTP methods are eligible for automatic transient retries.
/// </summary>
public enum RetrySafetyMode
{
    /// <summary>
    /// Only RFC 9110 safe HTTP methods (<c>GET</c>, <c>HEAD</c>, <c>OPTIONS</c>, <c>TRACE</c>) are retried unless explicitly overridden per request.
    /// </summary>
    SafeMethodsOnly = 0,

    /// <summary>
    /// Safe HTTP methods are retried automatically, and unsafe methods (<c>POST</c>, <c>PUT</c>, <c>PATCH</c>, <c>DELETE</c>) are retried only when a non-empty idempotency key header or per-request retry option is present.
    /// </summary>
    SafeMethodsOrIdempotencyKey = 1,

    /// <summary>
    /// All HTTP methods are eligible for transient retries (use only when downstream endpoints are inherently idempotent).
    /// </summary>
    AllMethods = 2
}
