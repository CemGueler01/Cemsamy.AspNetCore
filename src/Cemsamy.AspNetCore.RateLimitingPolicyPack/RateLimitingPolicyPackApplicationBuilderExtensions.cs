using Microsoft.AspNetCore.Builder;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Middleware helpers for the rate-limiting pack.
/// </summary>
public static class RateLimitingPolicyPackApplicationBuilderExtensions
{
    public static IApplicationBuilder UseRateLimitingPolicyPack(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseRateLimiter();
        return app;
    }
}
