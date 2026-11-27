using Microsoft.Extensions.DependencyInjection;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Service registration helpers for resilient named HTTP clients.
/// </summary>
public static class ResilientHttpClientPackServiceCollectionExtensions
{
    /// <summary>
    /// Registers the default named resilient HTTP clients (<see cref="ResilientHttpClientNames.ExternalAuth"/> and <see cref="ResilientHttpClientNames.ExternalApi"/>).
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddResilientHttpClientPack(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddHttpClient(ResilientHttpClientNames.ExternalAuth, client =>
            {
                client.Timeout = Timeout.InfiniteTimeSpan;
            })
            .AddToolkitStandardResilience();

        services.AddHttpClient(ResilientHttpClientNames.ExternalApi, client =>
            {
                client.Timeout = Timeout.InfiniteTimeSpan;
            })
            .AddToolkitStandardResilience();

        return services;
    }
}
