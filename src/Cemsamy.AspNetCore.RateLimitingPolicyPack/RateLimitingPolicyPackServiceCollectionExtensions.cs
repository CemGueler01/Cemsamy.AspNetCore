using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Service registration helpers for the rate-limiting pack.
/// </summary>
public static class RateLimitingPolicyPackServiceCollectionExtensions
{
    /// <summary>
    /// Registers the standard rate-limiting policies and standardized 429 rejection response handler.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddRateLimitingPolicyPack(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

            options.AddPolicy(
                RateLimitingPolicyNames.Auth,
                context => CreateSlidingWindowLimiter(context, permitLimit: 10, window: TimeSpan.FromMinutes(1), segmentsPerWindow: 4));

            options.AddPolicy(
                RateLimitingPolicyNames.PasswordReset,
                context => CreateSlidingWindowLimiter(context, permitLimit: 3, window: TimeSpan.FromMinutes(5), segmentsPerWindow: 5));

            options.AddPolicy(
                RateLimitingPolicyNames.Api,
                context => CreateSlidingWindowLimiter(context, permitLimit: 60, window: TimeSpan.FromMinutes(1), segmentsPerWindow: 4));

            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(
                context => CreateSlidingWindowLimiter(context, permitLimit: 60, window: TimeSpan.FromMinutes(1), segmentsPerWindow: 4));

            options.OnRejected = async (context, cancellationToken) =>
            {
                context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                context.HttpContext.Response.ContentType = "application/json";

                var retryAfter = context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfterValue)
                    ? retryAfterValue.TotalSeconds
                    : 60;

                context.HttpContext.Response.Headers.RetryAfter = retryAfter.ToString("F0", System.Globalization.CultureInfo.InvariantCulture);

                await context.HttpContext.Response.WriteAsJsonAsync(new
                {
                    error = "rate_limit_exceeded",
                    message = "Too many requests. Please try again later.",
                    retryAfterSeconds = (int)Math.Ceiling(retryAfter)
                }, cancellationToken);
            };
        });

        return services;
    }

    private static RateLimitPartition<string> CreateSlidingWindowLimiter(
        HttpContext context,
        int permitLimit,
        TimeSpan window,
        int segmentsPerWindow)
    {
        return RateLimitPartition.GetSlidingWindowLimiter(
            partitionKey: context.Connection.RemoteIpAddress?.ToString() ?? "anonymous",
            factory: _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = permitLimit,
                Window = window,
                SegmentsPerWindow = segmentsPerWindow,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 0
            });
    }
}
