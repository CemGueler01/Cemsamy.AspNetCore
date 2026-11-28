using System.Diagnostics;
using System.Globalization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

internal sealed class RateLimitingPolicyPackConfigureRateLimiterOptions : IConfigureOptions<RateLimiterOptions>
{
    private readonly IOptions<RateLimitingPolicyPackOptions> _packOptions;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<RateLimitingPolicyPackConfigureRateLimiterOptions> _logger;

    public RateLimitingPolicyPackConfigureRateLimiterOptions(
        IOptions<RateLimitingPolicyPackOptions> packOptions,
        TimeProvider timeProvider,
        ILogger<RateLimitingPolicyPackConfigureRateLimiterOptions> logger)
    {
        _packOptions = packOptions ?? throw new ArgumentNullException(nameof(packOptions));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public void Configure(RateLimiterOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        RateLimitingPolicyPackOptions packOptions = _packOptions.Value;

        options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

        RegisterNamedPolicy(options, RateLimitingPolicyNames.Auth, packOptions.Auth, packOptions);
        RegisterNamedPolicy(options, RateLimitingPolicyNames.PasswordReset, packOptions.PasswordReset, packOptions);
        RegisterNamedPolicy(options, RateLimitingPolicyNames.Api, packOptions.Api, packOptions);

        foreach (var (policyName, policyOptions) in packOptions.AdditionalPolicies)
        {
            RegisterNamedPolicy(options, policyName, policyOptions, packOptions);
        }

        var globalTracker = CreateTracker(packOptions.Global, packOptions.Partitioning);
        options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(httpContext =>
            EvaluateGlobalLimiter(httpContext, packOptions, globalTracker));

        options.OnRejected = (context, cancellationToken) =>
            HandleRejectedAsync(context, packOptions, cancellationToken);
    }

    private void RegisterNamedPolicy(
        RateLimiterOptions options,
        string policyName,
        RateLimitPolicyOptions policyOptions,
        RateLimitingPolicyPackOptions packOptions)
    {
        var tracker = CreateTracker(policyOptions, packOptions.Partitioning);

        options.AddPolicy(
            policyName,
            httpContext => CreatePartitionForRequest(httpContext, policyName, policyOptions, packOptions, tracker));
    }

    private BoundedPartitionTracker CreateTracker(
        RateLimitPolicyOptions policyOptions,
        RateLimitPartitioningOptions partitioning)
    {
        TimeSpan idleWindow = policyOptions.Algorithm == RateLimiterAlgorithm.TokenBucket
            ? policyOptions.ReplenishmentPeriod
            : policyOptions.Window;

        return new BoundedPartitionTracker(
            partitioning.MaxTrackedPartitionsPerPolicy,
            idleWindow,
            _timeProvider);
    }

    private RateLimitPartition<string> EvaluateGlobalLimiter(
        HttpContext httpContext,
        RateLimitingPolicyPackOptions packOptions,
        BoundedPartitionTracker globalTracker)
    {
        GlobalRateLimitOptions global = packOptions.Global;

        if (!global.Enabled)
        {
            return RateLimitPartition.GetNoLimiter("global:disabled");
        }

        if (global.BypassCorsPreflight && HttpMethods.IsOptions(httpContext.Request.Method))
        {
            return RateLimitPartition.GetNoLimiter("global:bypass-preflight");
        }

        if (IsExcludedPath(httpContext.Request.Path, global.ExcludedPaths))
        {
            return RateLimitPartition.GetNoLimiter("global:bypass-path");
        }

        if (global.BypassWhenEndpointHasPolicy)
        {
            Endpoint? endpoint = httpContext.GetEndpoint();
            if (endpoint is not null &&
                (endpoint.Metadata.GetMetadata<EnableRateLimitingAttribute>() is not null ||
                 endpoint.Metadata.GetMetadata<DisableRateLimitingAttribute>() is not null))
            {
                return RateLimitPartition.GetNoLimiter("global:bypass-endpoint-policy");
            }
        }

        return CreatePartitionForRequest(httpContext, "global", global, packOptions, globalTracker);
    }

    private static bool IsExcludedPath(PathString requestPath, IList<string> excludedPaths)
    {
        if (!requestPath.HasValue || excludedPaths.Count == 0)
        {
            return false;
        }

        foreach (string excluded in excludedPaths)
        {
            if (!string.IsNullOrEmpty(excluded) &&
                requestPath.StartsWithSegments(excluded, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private RateLimitPartition<string> CreatePartitionForRequest(
        HttpContext httpContext,
        string policyName,
        RateLimitPolicyOptions policyOptions,
        RateLimitingPolicyPackOptions packOptions,
        BoundedPartitionTracker tracker)
    {
        if (!policyOptions.Enabled)
        {
            return RateLimitPartition.GetNoLimiter($"{policyName}:disabled");
        }

        (string? rawKey, bool isFailClosed) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            httpContext,
            policyName,
            policyOptions,
            packOptions);

        if (isFailClosed || rawKey is null)
        {
            return RateLimitPartition.Get("fallback:fail-closed", _ => FailClosedRateLimiter.Instance);
        }

        (string effectiveKey, bool overflowTriggered) = tracker.ResolveOrOverflow(rawKey);
        if (overflowTriggered)
        {
            RateLimitingLog.PartitionCardinalityCapReached(
                _logger,
                policyName,
                packOptions.Partitioning.MaxTrackedPartitionsPerPolicy);
        }

        return CreateLimiterPartition(effectiveKey, policyOptions);
    }

    private static RateLimitPartition<string> CreateLimiterPartition(
        string partitionKey,
        RateLimitPolicyOptions policy)
    {
        return policy.Algorithm switch
        {
            RateLimiterAlgorithm.SlidingWindow => RateLimitPartition.GetSlidingWindowLimiter(
                partitionKey,
                _ => new SlidingWindowRateLimiterOptions
                {
                    PermitLimit = policy.PermitLimit,
                    Window = policy.Window,
                    SegmentsPerWindow = policy.SegmentsPerWindow,
                    QueueProcessingOrder = policy.QueueProcessingOrder,
                    QueueLimit = policy.QueueLimit,
                    AutoReplenishment = policy.AutoReplenishment
                }),

            RateLimiterAlgorithm.FixedWindow => RateLimitPartition.GetFixedWindowLimiter(
                partitionKey,
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = policy.PermitLimit,
                    Window = policy.Window,
                    QueueProcessingOrder = policy.QueueProcessingOrder,
                    QueueLimit = policy.QueueLimit,
                    AutoReplenishment = policy.AutoReplenishment
                }),

            RateLimiterAlgorithm.TokenBucket => RateLimitPartition.GetTokenBucketLimiter(
                partitionKey,
                _ => new TokenBucketRateLimiterOptions
                {
                    TokenLimit = policy.PermitLimit,
                    TokensPerPeriod = policy.TokensPerPeriod,
                    ReplenishmentPeriod = policy.ReplenishmentPeriod,
                    QueueProcessingOrder = policy.QueueProcessingOrder,
                    QueueLimit = policy.QueueLimit,
                    AutoReplenishment = policy.AutoReplenishment
                }),

            _ => throw new InvalidOperationException(
                $"Unsupported rate limiter algorithm '{policy.Algorithm}'.")
        };
    }

    private async ValueTask HandleRejectedAsync(
        OnRejectedContext context,
        RateLimitingPolicyPackOptions packOptions,
        CancellationToken cancellationToken)
    {
        HttpContext httpContext = context.HttpContext;
        if (httpContext.Response.HasStarted)
        {
            return;
        }

        httpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        httpContext.Response.Headers.CacheControl = "no-store";

        long? retryAfterSeconds = IpAddressPartitionNormalizer.ComputeRetryAfterSeconds(
            context.Lease,
            packOptions.ProblemDetails.DefaultRetryAfter);

        if (retryAfterSeconds.HasValue)
        {
            httpContext.Response.Headers.RetryAfter = retryAfterSeconds.Value.ToString(CultureInfo.InvariantCulture);
        }

        RateLimitingLog.RateLimitExceeded(
            _logger,
            httpContext.Request.Method,
            httpContext.Request.Path.Value ?? "/",
            retryAfterSeconds);

        if (packOptions.OnRejectedNotification is not null)
        {
            try
            {
                await packOptions.OnRejectedNotification(context, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (
                cancellationToken.IsCancellationRequested ||
                httpContext.RequestAborted.IsCancellationRequested)
            {
                return;
            }

            if (httpContext.Response.HasStarted)
            {
                return;
            }
        }

        if (HttpMethods.IsHead(httpContext.Request.Method))
        {
            return;
        }

        RateLimitProblemDetailsOptions pdOptions = packOptions.ProblemDetails;
        var problemDetails = new ProblemDetails
        {
            Type = pdOptions.Type,
            Title = pdOptions.Title,
            Status = StatusCodes.Status429TooManyRequests,
            Detail = pdOptions.Detail,
            Instance = pdOptions.IncludeInstance ? httpContext.Request.Path.Value : null
        };

        if (pdOptions.IncludeTraceId)
        {
            problemDetails.Extensions["traceId"] = Activity.Current?.Id ?? httpContext.TraceIdentifier;
        }

        if (pdOptions.IncludeRetryAfterInBody && retryAfterSeconds.HasValue)
        {
            problemDetails.Extensions["retryAfterSeconds"] = retryAfterSeconds.Value;
        }

        try
        {
            IProblemDetailsService? problemDetailsService =
                httpContext.RequestServices?.GetService<IProblemDetailsService>();

            if (problemDetailsService is not null)
            {
                bool written = await problemDetailsService.TryWriteAsync(new ProblemDetailsContext
                {
                    HttpContext = httpContext,
                    ProblemDetails = problemDetails
                }).ConfigureAwait(false);

                if (written)
                {
                    return;
                }
            }

            await httpContext.Response.WriteAsJsonAsync(
                problemDetails,
                options: null,
                contentType: "application/problem+json",
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (
            cancellationToken.IsCancellationRequested ||
            httpContext.RequestAborted.IsCancellationRequested)
        {
            // Client aborted connection before the 429 ProblemDetails body could be flushed.
        }
    }
}

internal static partial class RateLimitingLog
{
    [LoggerMessage(
        EventId = 4001,
        Level = LogLevel.Warning,
        Message = "Rate limit exceeded for {Method} {Path}. RetryAfterSeconds={RetryAfterSeconds}")]
    public static partial void RateLimitExceeded(
        ILogger logger,
        string method,
        string path,
        long? retryAfterSeconds);

    [LoggerMessage(
        EventId = 4002,
        Level = LogLevel.Warning,
        Message = "Active partition cap ({MaxTrackedPartitions}) reached for policy '{PolicyName}'; routing unseen keys to overflow:shared.")]
    public static partial void PartitionCardinalityCapReached(
        ILogger logger,
        string policyName,
        int maxTrackedPartitions);
}
