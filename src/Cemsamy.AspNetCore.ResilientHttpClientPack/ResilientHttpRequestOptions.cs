namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Per-request HTTP options and header constants used by the resilient HTTP client pipeline.
/// </summary>
public static class ResilientHttpRequestOptions
{
    /// <summary>
    /// Per-request <see cref="HttpRequestMessage.Options"/> key that explicitly enables or disables retries for a single request.
    /// </summary>
    public static HttpRequestOptionsKey<bool> AllowRetryKey { get; } = new("Cemsamy.ResilientHttpClientPack.AllowRetry");

    /// <summary>
    /// Default HTTP header name inspected for non-empty idempotency keys when <see cref="RetrySafetyMode.SafeMethodsOrIdempotencyKey"/> is active.
    /// </summary>
    public const string DefaultIdempotencyKeyHeaderName = "Idempotency-Key";
}
