using System.Diagnostics.CodeAnalysis;
using System.Net;
using Polly;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Configuration options for a single resilient named or typed <see cref="HttpClient"/>.
/// </summary>
public sealed class ResilientHttpClientOptions
{
    /// <summary>
    /// Gets or sets an optional base address applied to the configured <see cref="HttpClient"/>.
    /// Must be an absolute <c>http</c> or <c>https</c> URI when specified.
    /// </summary>
    public Uri? BaseAddress { get; set; }

    /// <summary>
    /// Gets or sets the resilience profile associated with this client configuration.
    /// </summary>
    public ResilientHttpClientProfile Profile { get; set; }

    /// <summary>
    /// Gets or sets the overall timeout applied across all retry attempts for a single logical request.
    /// Defaults to 30 seconds.
    /// </summary>
    public TimeSpan TotalRequestTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets the timeout applied to each individual HTTP attempt.
    /// Defaults to 10 seconds.
    /// </summary>
    public TimeSpan AttemptTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the retry strategy configuration.
    /// </summary>
    public ResilientHttpRetryOptions Retry { get; set; } = new();

    /// <summary>
    /// Gets or sets the circuit breaker strategy configuration.
    /// </summary>
    public ResilientHttpCircuitBreakerOptions CircuitBreaker { get; set; } = new();

    /// <summary>
    /// Gets or sets the optional concurrency rate limiter configuration.
    /// </summary>
    public ResilientHttpRateLimiterOptions RateLimiter { get; set; } = new();

    /// <summary>
    /// Gets or sets the hardened <see cref="SocketsHttpHandler"/> transport configuration.
    /// </summary>
    public ResilientHttpTransportOptions Transport { get; set; } = new();

    /// <summary>
    /// Gets or sets a value indicating whether previously registered <see cref="Microsoft.Extensions.Http.Resilience.ResilienceHandler"/>
    /// instances on the client builder should be removed before applying the toolkit pipeline.
    /// Defaults to <see langword="true"/> to prevent multiplicative retry stacking.
    /// </summary>
    public bool ReplaceExistingResilienceHandlers { get; set; } = true;

    /// <summary>
    /// Gets the collection of additional HTTP header names whose values must be redacted in client logs.
    /// </summary>
    public IList<string> AdditionalRedactedHeaders { get; } = new List<string>();

    /// <summary>
    /// Creates a new <see cref="ResilientHttpClientOptions"/> initialized with the hardened defaults for the specified <paramref name="profile"/>.
    /// </summary>
    /// <param name="profile">The resilience profile preset to create.</param>
    /// <returns>A configured <see cref="ResilientHttpClientOptions"/> instance.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="profile"/> is not a defined <see cref="ResilientHttpClientProfile"/> value.</exception>
    public static ResilientHttpClientOptions CreatePreset(ResilientHttpClientProfile profile)
    {
        return profile switch
        {
            ResilientHttpClientProfile.Standard => new ResilientHttpClientOptions
            {
                Profile = ResilientHttpClientProfile.Standard,
                TotalRequestTimeout = TimeSpan.FromSeconds(30),
                AttemptTimeout = TimeSpan.FromSeconds(10),
                Retry = new ResilientHttpRetryOptions
                {
                    MaxRetryAttempts = 3,
                    Delay = TimeSpan.FromSeconds(1),
                    BackoffType = DelayBackoffType.Exponential,
                    UseJitter = true,
                    MaxDelay = TimeSpan.FromSeconds(10),
                    ShouldRetryAfterHeader = true,
                    MaxRetryAfterDelay = TimeSpan.FromSeconds(10),
                    SafetyMode = RetrySafetyMode.SafeMethodsOrIdempotencyKey
                },
                CircuitBreaker = new ResilientHttpCircuitBreakerOptions
                {
                    FailureRatio = 0.10,
                    MinimumThroughput = 30,
                    SamplingDuration = TimeSpan.FromSeconds(30),
                    BreakDuration = TimeSpan.FromSeconds(15)
                },
                Transport = new ResilientHttpTransportOptions
                {
                    ConnectTimeout = TimeSpan.FromSeconds(5),
                    PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                    PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1),
                    AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli
                }
            },
            ResilientHttpClientProfile.FastFail => new ResilientHttpClientOptions
            {
                Profile = ResilientHttpClientProfile.FastFail,
                TotalRequestTimeout = TimeSpan.FromSeconds(10),
                AttemptTimeout = TimeSpan.FromSeconds(3),
                Retry = new ResilientHttpRetryOptions
                {
                    MaxRetryAttempts = 2,
                    Delay = TimeSpan.FromMilliseconds(300),
                    BackoffType = DelayBackoffType.Exponential,
                    UseJitter = true,
                    MaxDelay = TimeSpan.FromSeconds(2),
                    ShouldRetryAfterHeader = true,
                    MaxRetryAfterDelay = TimeSpan.FromSeconds(3),
                    SafetyMode = RetrySafetyMode.SafeMethodsOnly
                },
                CircuitBreaker = new ResilientHttpCircuitBreakerOptions
                {
                    FailureRatio = 0.20,
                    MinimumThroughput = 20,
                    SamplingDuration = TimeSpan.FromSeconds(15),
                    BreakDuration = TimeSpan.FromSeconds(15)
                },
                Transport = new ResilientHttpTransportOptions
                {
                    ConnectTimeout = TimeSpan.FromSeconds(2),
                    PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                    PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1),
                    AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli
                }
            },
            ResilientHttpClientProfile.BackgroundJob => new ResilientHttpClientOptions
            {
                Profile = ResilientHttpClientProfile.BackgroundJob,
                TotalRequestTimeout = TimeSpan.FromSeconds(120),
                AttemptTimeout = TimeSpan.FromSeconds(30),
                Retry = new ResilientHttpRetryOptions
                {
                    MaxRetryAttempts = 4,
                    Delay = TimeSpan.FromSeconds(2),
                    BackoffType = DelayBackoffType.Exponential,
                    UseJitter = true,
                    MaxDelay = TimeSpan.FromSeconds(30),
                    ShouldRetryAfterHeader = true,
                    MaxRetryAfterDelay = TimeSpan.FromSeconds(30),
                    SafetyMode = RetrySafetyMode.SafeMethodsOrIdempotencyKey
                },
                CircuitBreaker = new ResilientHttpCircuitBreakerOptions
                {
                    FailureRatio = 0.25,
                    MinimumThroughput = 20,
                    SamplingDuration = TimeSpan.FromSeconds(60),
                    BreakDuration = TimeSpan.FromSeconds(30)
                },
                Transport = new ResilientHttpTransportOptions
                {
                    ConnectTimeout = TimeSpan.FromSeconds(10),
                    PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                    PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1),
                    AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli
                }
            },
            _ => throw new ArgumentOutOfRangeException(nameof(profile), profile, "Unsupported resilience client profile.")
        };
    }

    internal void CopyFrom(ResilientHttpClientOptions source)
    {
        ArgumentNullException.ThrowIfNull(source);

        BaseAddress = source.BaseAddress;
        Profile = source.Profile;
        TotalRequestTimeout = source.TotalRequestTimeout;
        AttemptTimeout = source.AttemptTimeout;
        ReplaceExistingResilienceHandlers = source.ReplaceExistingResilienceHandlers;

        if (source.Retry is not null)
        {
            Retry.CopyFrom(source.Retry);
        }

        if (source.CircuitBreaker is not null)
        {
            CircuitBreaker.CopyFrom(source.CircuitBreaker);
        }

        if (source.RateLimiter is not null)
        {
            RateLimiter.CopyFrom(source.RateLimiter);
        }

        if (source.Transport is not null)
        {
            Transport.CopyFrom(source.Transport);
        }

        AdditionalRedactedHeaders.Clear();
        for (int i = 0; i < source.AdditionalRedactedHeaders.Count; i++)
        {
            AdditionalRedactedHeaders.Add(source.AdditionalRedactedHeaders[i]);
        }
    }
}

/// <summary>
/// Retry strategy options for <see cref="ResilientHttpClientOptions"/>.
/// </summary>
public sealed class ResilientHttpRetryOptions
{
    /// <summary>
    /// Gets or sets the maximum number of retry attempts (between 0 and 10).
    /// Defaults to 3.
    /// </summary>
    public int MaxRetryAttempts { get; set; } = 3;

    /// <summary>
    /// Gets or sets the base delay between retry attempts.
    /// Defaults to 1 second.
    /// </summary>
    public TimeSpan Delay { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Gets or sets the backoff curve applied between retry attempts.
    /// Defaults to <see cref="DelayBackoffType.Exponential"/>.
    /// </summary>
    public DelayBackoffType BackoffType { get; set; } = DelayBackoffType.Exponential;

    /// <summary>
    /// Gets or sets a value indicating whether jitter is applied to retry delays.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool UseJitter { get; set; } = true;

    /// <summary>
    /// Gets or sets the maximum computed backoff delay between retries.
    /// Defaults to 10 seconds.
    /// </summary>
    public TimeSpan MaxDelay { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets a value indicating whether <c>Retry-After</c> response headers are honored when computing retry delays.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool ShouldRetryAfterHeader { get; set; } = true;

    /// <summary>
    /// Gets or sets the upper bound applied when honoring a server-supplied <c>Retry-After</c> header.
    /// Defaults to 10 seconds.
    /// </summary>
    public TimeSpan MaxRetryAfterDelay { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the HTTP method idempotency policy governing which methods may be retried.
    /// Defaults to <see cref="RetrySafetyMode.SafeMethodsOrIdempotencyKey"/>.
    /// </summary>
    public RetrySafetyMode SafetyMode { get; set; } = RetrySafetyMode.SafeMethodsOrIdempotencyKey;

    /// <summary>
    /// Gets or sets the header name inspected for non-empty idempotency keys when <see cref="SafetyMode"/>
    /// is <see cref="RetrySafetyMode.SafeMethodsOrIdempotencyKey"/>.
    /// Defaults to <see cref="ResilientHttpRequestOptions.DefaultIdempotencyKeyHeaderName"/>.
    /// </summary>
    public string IdempotencyKeyHeaderName { get; set; } = ResilientHttpRequestOptions.DefaultIdempotencyKeyHeaderName;

    internal void CopyFrom(ResilientHttpRetryOptions source)
    {
        MaxRetryAttempts = source.MaxRetryAttempts;
        Delay = source.Delay;
        BackoffType = source.BackoffType;
        UseJitter = source.UseJitter;
        MaxDelay = source.MaxDelay;
        ShouldRetryAfterHeader = source.ShouldRetryAfterHeader;
        MaxRetryAfterDelay = source.MaxRetryAfterDelay;
        SafetyMode = source.SafetyMode;
        IdempotencyKeyHeaderName = source.IdempotencyKeyHeaderName;
    }
}

/// <summary>
/// Circuit breaker strategy options for <see cref="ResilientHttpClientOptions"/>.
/// </summary>
public sealed class ResilientHttpCircuitBreakerOptions
{
    /// <summary>
    /// Gets or sets the failure-to-total ratio threshold in <c>(0, 1]</c> that opens the circuit.
    /// Defaults to <c>0.10</c>.
    /// </summary>
    public double FailureRatio { get; set; } = 0.10;

    /// <summary>
    /// Gets or sets the minimum number of requests within <see cref="SamplingDuration"/> before failure ratio is evaluated.
    /// Must be at least 2. Defaults to 30.
    /// </summary>
    public int MinimumThroughput { get; set; } = 30;

    /// <summary>
    /// Gets or sets the sliding sampling window duration for circuit breaker health evaluation.
    /// Must be at least <c>2 * AttemptTimeout</c>. Defaults to 30 seconds.
    /// </summary>
    public TimeSpan SamplingDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets or sets the duration the circuit remains open before transitioning to half-open.
    /// Must be at least 500ms. Defaults to 15 seconds.
    /// </summary>
    public TimeSpan BreakDuration { get; set; } = TimeSpan.FromSeconds(15);

    internal void CopyFrom(ResilientHttpCircuitBreakerOptions source)
    {
        FailureRatio = source.FailureRatio;
        MinimumThroughput = source.MinimumThroughput;
        SamplingDuration = source.SamplingDuration;
        BreakDuration = source.BreakDuration;
    }
}

/// <summary>
/// Optional outbound concurrency rate limiter options for <see cref="ResilientHttpClientOptions"/>.
/// </summary>
public sealed class ResilientHttpRateLimiterOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether outbound concurrency rate limiting is enabled.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Gets or sets the maximum number of concurrent in-flight requests allowed when <see cref="Enabled"/> is <see langword="true"/>.
    /// Defaults to 1000.
    /// </summary>
    public int PermitLimit { get; set; } = 1000;

    /// <summary>
    /// Gets or sets the maximum number of queued requests allowed when all concurrency permits are in use.
    /// Defaults to 0.
    /// </summary>
    public int QueueLimit { get; set; }

    internal void CopyFrom(ResilientHttpRateLimiterOptions source)
    {
        Enabled = source.Enabled;
        PermitLimit = source.PermitLimit;
        QueueLimit = source.QueueLimit;
    }
}

/// <summary>
/// Hardened <see cref="SocketsHttpHandler"/> transport options for <see cref="ResilientHttpClientOptions"/>.
/// </summary>
public sealed class ResilientHttpTransportOptions
{
    /// <summary>
    /// Gets or sets the TCP/TLS connection establishment timeout.
    /// Must satisfy <c>0 &lt; ConnectTimeout &lt;= AttemptTimeout</c>. Defaults to 5 seconds.
    /// </summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Gets or sets the maximum lifetime of pooled connections before DNS refresh replacement.
    /// Defaults to 5 minutes.
    /// </summary>
    public TimeSpan PooledConnectionLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the maximum idle time a pooled connection may remain open.
    /// Must not exceed <see cref="PooledConnectionLifetime"/>. Defaults to 1 minute.
    /// </summary>
    public TimeSpan PooledConnectionIdleTimeout { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Gets or sets a value indicating whether <see cref="SocketsHttpHandler"/> stores and transmits cookies.
    /// Defaults to <see langword="false"/> to prevent cross-tenant cookie leakage across pooled handlers.
    /// </summary>
    [SuppressMessage(
        "Performance",
        "CA1805:Do not initialize unnecessarily",
        Justification = "Contract RHC-R06 mandates explicit false default initializer for security auditability.")]
    public bool UseCookies { get; set; } = false;

    /// <summary>
    /// Gets or sets a value indicating whether <see cref="SocketsHttpHandler"/> automatically follows HTTP redirects.
    /// Defaults to <see langword="false"/> to prevent sensitive header leakage and SSRF redirect pivoting.
    /// </summary>
    [SuppressMessage(
        "Performance",
        "CA1805:Do not initialize unnecessarily",
        Justification = "Contract RHC-R07 mandates explicit false default initializer for security auditability.")]
    public bool AllowAutoRedirect { get; set; } = false;

    /// <summary>
    /// Gets or sets the maximum number of automatic redirections if redirection is explicitly enabled.
    /// Must be between 1 and 10. Defaults to 5.
    /// </summary>
    public int MaxAutomaticRedirections { get; set; } = 5;

    /// <summary>
    /// Gets or sets the automatic response decompression methods enabled on <see cref="SocketsHttpHandler"/>.
    /// Defaults to <see cref="DecompressionMethods.GZip"/>, <see cref="DecompressionMethods.Deflate"/>, and <see cref="DecompressionMethods.Brotli"/>.
    /// </summary>
    public DecompressionMethods AutomaticDecompression { get; set; } =
        DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli;

    internal void CopyFrom(ResilientHttpTransportOptions source)
    {
        ConnectTimeout = source.ConnectTimeout;
        PooledConnectionLifetime = source.PooledConnectionLifetime;
        PooledConnectionIdleTimeout = source.PooledConnectionIdleTimeout;
        UseCookies = source.UseCookies;
        AllowAutoRedirect = source.AllowAutoRedirect;
        MaxAutomaticRedirections = source.MaxAutomaticRedirections;
        AutomaticDecompression = source.AutomaticDecompression;
    }
}
