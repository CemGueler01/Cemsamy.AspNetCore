using Microsoft.AspNetCore.Builder;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Middleware helpers for the rate-limiting pack.
/// </summary>
public static class RateLimitingPolicyPackApplicationBuilderExtensions
{
    /// <summary>
    /// Adds the ASP.NET Core rate-limiting middleware configured by the rate-limiting policy pack.
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The updated application builder.</returns>
    public static IApplicationBuilder UseRateLimitingPolicyPack(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.UseRateLimiter();
        return app;
    }
}
