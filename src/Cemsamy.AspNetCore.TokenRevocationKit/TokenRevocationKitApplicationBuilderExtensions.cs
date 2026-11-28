using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Application pipeline helpers for token revocation enforcement.
/// </summary>
public static class TokenRevocationKitApplicationBuilderExtensions
{
    /// <summary>
    /// Adds <see cref="TokenRevocationMiddleware"/> to the ASP.NET Core request pipeline.
    /// Must be registered after <c>UseAuthentication()</c> and before <c>UseAuthorization()</c>
    /// so unauthenticated or malformed requests are short-circuited without querying the revocation store.
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The updated application builder.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when <c>AddTokenRevocationKit</c> was not called on the service collection prior to <see cref="UseTokenRevocation"/>.
    /// </exception>
    public static IApplicationBuilder UseTokenRevocation(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        if (app.ApplicationServices.GetService<TokenRevocationKitMarkerService>() is null)
        {
            throw new InvalidOperationException(
                "TokenRevocationKit services have not been registered. Call services.AddTokenRevocationKit(...) before app.UseTokenRevocation().");
        }

        return app.UseMiddleware<TokenRevocationMiddleware>();
    }
}
