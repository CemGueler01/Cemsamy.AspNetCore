using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Middleware helpers for the rate-limiting policy pack.
/// </summary>
public static class RateLimitingPolicyPackApplicationBuilderExtensions
{
    /// <summary>
    /// Adds the ASP.NET Core rate-limiting middleware configured by <c>RateLimitingPolicyPack</c>.
    /// Register after <c>UseForwardedHeaders()</c>, <c>UseRouting()</c>, <c>UseCors()</c>, and
    /// <c>UseAuthentication()</c>, and before <c>UseAuthorization()</c> and endpoint mapping.
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The updated application builder.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when <c>AddRateLimitingPolicyPack</c> was not called prior to <see cref="UseRateLimitingPolicyPack"/>.
    /// </exception>
    public static IApplicationBuilder UseRateLimitingPolicyPack(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        if (app.ApplicationServices.GetService<RateLimitingPolicyPackMarkerService>() is null)
        {
            throw new InvalidOperationException(
                "RateLimitingPolicyPack services have not been registered. Call services.AddRateLimitingPolicyPack(...) before app.UseRateLimitingPolicyPack().");
        }

        app.UseRateLimiter();
        return app;
    }
}
