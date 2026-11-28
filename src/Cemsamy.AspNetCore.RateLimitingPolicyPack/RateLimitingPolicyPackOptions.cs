using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Root configuration options for <c>Cemsamy.AspNetCore.RateLimitingPolicyPack</c>.
/// </summary>
public sealed class RateLimitingPolicyPackOptions
{
    /// <summary>
    /// Default configuration section name for rate-limiting policy pack settings.
    /// </summary>
    public const string SectionName = "RateLimitingPolicyPack";

    /// <summary>
    /// Gets or sets the rate-limiting policy configuration for <see cref="RateLimitingPolicyNames.Auth"/>.
    /// </summary>
    public RateLimitPolicyOptions Auth { get; set; } = new()
    {
        PermitLimit = 10,
        Window = TimeSpan.FromMinutes(1),
        SegmentsPerWindow = 4
    };

    /// <summary>
    /// Gets or sets the rate-limiting policy configuration for <see cref="RateLimitingPolicyNames.PasswordReset"/>.
    /// </summary>
    public RateLimitPolicyOptions PasswordReset { get; set; } = new()
    {
        PermitLimit = 5,
        Window = TimeSpan.FromMinutes(5),
        SegmentsPerWindow = 5
    };

    /// <summary>
    /// Gets or sets the rate-limiting policy configuration for <see cref="RateLimitingPolicyNames.Api"/>.
    /// </summary>
    public RateLimitPolicyOptions Api { get; set; } = new()
    {
        PermitLimit = 100,
        Window = TimeSpan.FromMinutes(1),
        SegmentsPerWindow = 4,
        PartitionStrategy = PartitionKeyStrategy.AuthenticatedUserOrIp
    };

    /// <summary>
    /// Gets or sets the global fallback rate-limiting configuration applied to endpoints without an explicit
    /// rate-limiting attribute or exclusion rule.
    /// </summary>
    public GlobalRateLimitOptions Global { get; set; } = new();

    /// <summary>
    /// Gets the dictionary of additional named policies registered alongside the built-in policies.
    /// </summary>
    public IDictionary<string, RateLimitPolicyOptions> AdditionalPolicies { get; } =
        new Dictionary<string, RateLimitPolicyOptions>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Gets or sets the partitioning, IP normalization, and cardinality protection settings.
    /// </summary>
    public RateLimitPartitioningOptions Partitioning { get; set; } = new();

    /// <summary>
    /// Gets or sets the RFC 9457 ProblemDetails formatting options for HTTP 429 responses.
    /// </summary>
    public RateLimitProblemDetailsOptions ProblemDetails { get; set; } = new();

    /// <summary>
    /// Gets or sets an optional callback to resolve a custom partition key for a given request and policy name.
    /// Returning a non-whitespace value overrides built-in user/IP key resolution for that request.
    /// </summary>
    public Func<HttpContext, string, string?>? CustomPartitionKeyResolver { get; set; }

    /// <summary>
    /// Gets or sets an optional notification callback invoked when a request is rejected with HTTP 429.
    /// </summary>
    public Func<OnRejectedContext, CancellationToken, ValueTask>? OnRejectedNotification { get; set; }
}

/// <summary>
/// Configuration options for an individual named or global rate-limiting policy.
/// </summary>
public class RateLimitPolicyOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether this policy enforces rate limits.
    /// When <see langword="false"/>, requests matching this policy are permitted without limiting.
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Gets or sets the rate-limiting algorithm used by this policy.
    /// </summary>
    /// <value>Defaults to <see cref="RateLimiterAlgorithm.SlidingWindow"/>.</value>
    public RateLimiterAlgorithm Algorithm { get; set; }

    /// <summary>
    /// Gets or sets the maximum number of permits allowed per window (or maximum token bucket capacity).
    /// </summary>
    /// <value>Defaults to <c>60</c>.</value>
    public int PermitLimit { get; set; } = 60;

    /// <summary>
    /// Gets or sets the window duration used by sliding-window and fixed-window algorithms.
    /// </summary>
    /// <value>Defaults to 1 minute.</value>
    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Gets or sets the number of segments per window when <see cref="Algorithm"/> is
    /// <see cref="RateLimiterAlgorithm.SlidingWindow"/>.
    /// </summary>
    /// <value>Defaults to <c>4</c>.</value>
    public int SegmentsPerWindow { get; set; } = 4;

    /// <summary>
    /// Gets or sets the number of tokens replenished per period when <see cref="Algorithm"/> is
    /// <see cref="RateLimiterAlgorithm.TokenBucket"/>.
    /// </summary>
    /// <value>Defaults to <c>60</c>.</value>
    public int TokensPerPeriod { get; set; } = 60;

    /// <summary>
    /// Gets or sets the replenishment interval when <see cref="Algorithm"/> is
    /// <see cref="RateLimiterAlgorithm.TokenBucket"/>.
    /// </summary>
    /// <value>Defaults to 1 minute.</value>
    public TimeSpan ReplenishmentPeriod { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Gets or sets the maximum queued requests when permits are exhausted.
    /// Keeping this at <c>0</c> rejects excess requests immediately to mitigate Slowloris connection exhaustion.
    /// </summary>
    /// <value>Defaults to <c>0</c>.</value>
    public int QueueLimit { get; set; }

    /// <summary>
    /// Gets or sets the queue processing order when <see cref="QueueLimit"/> is greater than <c>0</c>.
    /// </summary>
    /// <value>Defaults to <see cref="QueueProcessingOrder.OldestFirst"/>.</value>
    public QueueProcessingOrder QueueProcessingOrder { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the limiter automatically replenishes permits on a timer.
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool AutoReplenishment { get; set; } = true;

    /// <summary>
    /// Gets or sets how partition keys are derived for this policy.
    /// </summary>
    /// <value>Defaults to <see cref="PartitionKeyStrategy.ClientIp"/>.</value>
    public PartitionKeyStrategy PartitionStrategy { get; set; }
}

/// <summary>
/// Configuration options for the global fallback rate limiter.
/// </summary>
public sealed class GlobalRateLimitOptions : RateLimitPolicyOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether the global limiter is bypassed when an endpoint already declares
    /// explicit rate-limiting metadata (<see cref="EnableRateLimitingAttribute"/> or <see cref="DisableRateLimitingAttribute"/>).
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool BypassWhenEndpointHasPolicy { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether HTTP <c>OPTIONS</c> preflight requests bypass the global limiter.
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool BypassCorsPreflight { get; set; } = true;

    /// <summary>
    /// Gets the path prefixes excluded from the global fallback limiter (matched on path segment boundaries).
    /// </summary>
    /// <value>Defaults to <c>["/health", "/healthz", "/ready", "/live"]</c>.</value>
    public IList<string> ExcludedPaths { get; } = new List<string>
    {
        "/health",
        "/healthz",
        "/ready",
        "/live"
    };
}

/// <summary>
/// Configuration options controlling IP subnet masking, user claim extraction, and partition cardinality bounds.
/// </summary>
public sealed class RateLimitPartitioningOptions
{
    /// <summary>
    /// Gets or sets the CIDR prefix length applied to IPv4 addresses during partitioning.
    /// </summary>
    /// <value>Defaults to <c>32</c> (per-host IPv4).</value>
    public int Ipv4PrefixLength { get; set; } = 32;

    /// <summary>
    /// Gets or sets the CIDR prefix length applied to IPv6 addresses during partitioning.
    /// </summary>
    /// <value>Defaults to <c>64</c> (subnet-level IPv6 to prevent address-rotation bypass).</value>
    public int Ipv6PrefixLength { get; set; } = 64;

    /// <summary>
    /// Gets or sets a value indicating whether IPv4-mapped IPv6 addresses (<c>::ffff:a.b.c.d</c>)
    /// are unwrapped to IPv4 before applying subnet masking.
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool NormalizeIpv4MappedIpv6 { get; set; } = true;

    /// <summary>
    /// Gets or sets the behavior when <c>Connection.RemoteIpAddress</c> is <see langword="null"/>
    /// and no authenticated user partition applies.
    /// </summary>
    /// <value>Defaults to <see cref="MissingClientIpBehavior.UseSharedFallbackPartition"/>.</value>
    public MissingClientIpBehavior MissingClientIpBehavior { get; set; }

    /// <summary>
    /// Gets the ordered list of claim types inspected on an authenticated <see cref="ClaimsPrincipal"/>
    /// when <see cref="PartitionKeyStrategy.AuthenticatedUserOrIp"/> is active.
    /// </summary>
    /// <value>Defaults to <c>[ClaimTypes.NameIdentifier, "sub"]</c>.</value>
    public IList<string> UserIdClaimTypes { get; } = new List<string>
    {
        ClaimTypes.NameIdentifier,
        "sub"
    };

    /// <summary>
    /// Gets or sets the maximum number of active partition keys tracked per policy before unseen keys
    /// are routed to the shared <c>overflow:shared</c> partition to prevent memory exhaustion.
    /// </summary>
    /// <value>Defaults to <c>10,000</c>.</value>
    public int MaxTrackedPartitionsPerPolicy { get; set; } = 10_000;

    /// <summary>
    /// Gets or sets the upper bound permitted for <see cref="RateLimitPolicyOptions.QueueLimit"/>
    /// across all configured policies.
    /// </summary>
    /// <value>Defaults to <c>100</c>.</value>
    public int MaxAllowedQueueLimit { get; set; } = 100;
}

/// <summary>
/// Configuration options for RFC 9457 ProblemDetails payloads emitted on HTTP 429 rejections.
/// </summary>
public sealed class RateLimitProblemDetailsOptions
{
    /// <summary>
    /// Gets or sets the problem type URI reference included in HTTP 429 responses.
    /// </summary>
    /// <value>Defaults to <c>"https://tools.ietf.org/html/rfc6585#section-4"</c>.</value>
    public string Type { get; set; } = "https://tools.ietf.org/html/rfc6585#section-4";

    /// <summary>
    /// Gets or sets the short human-readable problem summary.
    /// </summary>
    /// <value>Defaults to <c>"Too Many Requests"</c>.</value>
    public string Title { get; set; } = "Too Many Requests";

    /// <summary>
    /// Gets or sets the optional human-readable explanation specific to this rate-limit rejection.
    /// </summary>
    /// <value>Defaults to <c>"Rate limit exceeded. Please try again later."</c>.</value>
    public string? Detail { get; set; } = "Rate limit exceeded. Please try again later.";

    /// <summary>
    /// Gets or sets a value indicating whether the W3C <c>traceId</c> extension member is emitted.
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool IncludeTraceId { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the <c>instance</c> member (request path without query string) is emitted.
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool IncludeInstance { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether <c>retryAfterSeconds</c> is included in the ProblemDetails body
    /// when a retry duration is available.
    /// </summary>
    /// <value>Defaults to <see langword="true"/>.</value>
    public bool IncludeRetryAfterInBody { get; set; } = true;

    /// <summary>
    /// Gets or sets an optional fallback retry-after duration emitted only when the rate limiter lease
    /// does not provide <c>MetadataName.RetryAfter</c>. When <see langword="null"/>, <c>Retry-After</c>
    /// is omitted if lease metadata is absent.
    /// </summary>
    public TimeSpan? DefaultRetryAfter { get; set; }
}
