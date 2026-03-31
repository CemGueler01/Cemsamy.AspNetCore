using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Builder helpers for applying the toolkit's default resilience pipeline to custom HTTP clients.
/// </summary>
public static class ResilientHttpClientBuilderExtensions
{
    public static IHttpClientBuilder AddToolkitStandardResilience(this IHttpClientBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.AddStandardResilienceHandler();
        return builder;
    }
}
