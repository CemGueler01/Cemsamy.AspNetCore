using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Builder helpers for applying the toolkit's default resilience pipeline to custom HTTP clients.
/// </summary>
public static class ResilientHttpClientBuilderExtensions
{
    /// <summary>
    /// Applies the toolkit's standard HTTP resilience handler pipeline to the HTTP client builder.
    /// </summary>
    /// <param name="builder">The HTTP client builder.</param>
    /// <returns>The updated HTTP client builder.</returns>
    public static IHttpClientBuilder AddToolkitStandardResilience(this IHttpClientBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddStandardResilienceHandler();
        return builder;
    }
}
