using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

internal sealed class RateLimitingPolicyPackMarkerService;

/// <summary>
/// Service registration helpers for <c>Cemsamy.AspNetCore.RateLimitingPolicyPack</c>.
/// </summary>
public static class RateLimitingPolicyPackServiceCollectionExtensions
{
    /// <summary>
    /// Registers the standard rate-limiting policies and RFC 9457 HTTP 429 rejection handler using default options.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddRateLimitingPolicyPack(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddOptions<RateLimitingPolicyPackOptions>();
        return AddRateLimitingPolicyPackCore(services, configure: null);
    }

    /// <summary>
    /// Registers the standard rate-limiting policies and RFC 9457 HTTP 429 rejection handler
    /// with programmatic configuration.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">A delegate to configure <see cref="RateLimitingPolicyPackOptions"/>.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddRateLimitingPolicyPack(
        this IServiceCollection services,
        Action<RateLimitingPolicyPackOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddOptions<RateLimitingPolicyPackOptions>();
        return AddRateLimitingPolicyPackCore(services, configure);
    }

    /// <summary>
    /// Registers the standard rate-limiting policies and RFC 9457 HTTP 429 rejection handler
    /// bound from configuration with optional programmatic overrides.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The application configuration.</param>
    /// <param name="sectionName">
    /// The configuration section name. Defaults to <see cref="RateLimitingPolicyPackOptions.SectionName"/>.
    /// </param>
    /// <param name="configure">An optional delegate applied after configuration binding.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddRateLimitingPolicyPack(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = RateLimitingPolicyPackOptions.SectionName,
        Action<RateLimitingPolicyPackOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);

        services.AddOptions<RateLimitingPolicyPackOptions>()
            .Bind(configuration.GetSection(sectionName));

        return AddRateLimitingPolicyPackCore(services, configure);
    }

    private static IServiceCollection AddRateLimitingPolicyPackCore(
        IServiceCollection services,
        Action<RateLimitingPolicyPackOptions>? configure)
    {
        if (configure is not null)
        {
            services.Configure(configure);
        }

        if (!services.Any(descriptor => descriptor.ServiceType == typeof(RateLimitingPolicyPackMarkerService)))
        {
            services.AddRateLimiter(_ => { });
        }

        services.TryAddSingleton<RateLimitingPolicyPackMarkerService>();
        services.TryAddSingleton(TimeProvider.System);

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<RateLimitingPolicyPackOptions>, RateLimitingPolicyPackOptionsValidator>());

        services.AddOptions<RateLimitingPolicyPackOptions>()
            .ValidateOnStart();

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<RateLimiterOptions>, RateLimitingPolicyPackConfigureRateLimiterOptions>());

        return services;
    }
}
