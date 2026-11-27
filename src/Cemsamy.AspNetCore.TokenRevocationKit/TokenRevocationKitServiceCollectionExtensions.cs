using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Dependency-injection helpers for token revocation.
/// </summary>
public static class TokenRevocationKitServiceCollectionExtensions
{
    /// <summary>
    /// Registers token revocation services using the <c>TokenRevocation</c> configuration section.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The application configuration.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddTokenRevocationKit(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var section = configuration.GetSection(TokenRevocationOptions.SectionName);
        var options = section.Get<TokenRevocationOptions>() ?? new TokenRevocationOptions();

        services.Configure<TokenRevocationOptions>(section);

        if (options.Provider is TokenRevocationProvider.Redis or TokenRevocationProvider.Hybrid)
        {
            EnsureDistributedCache(services, options);
        }

        services.TryAddSingleton<InMemoryTokenBlacklistService>();

        services.TryAddSingleton<ITokenBlacklistService>(serviceProvider =>
        {
            var currentOptions = serviceProvider.GetRequiredService<IOptions<TokenRevocationOptions>>().Value;

            return currentOptions.Provider switch
            {
                TokenRevocationProvider.Redis => new RedisTokenBlacklistService(
                    serviceProvider.GetRequiredService<IDistributedCache>(),
                    serviceProvider.GetRequiredService<IOptions<TokenRevocationOptions>>(),
                    serviceProvider.GetRequiredService<ILogger<RedisTokenBlacklistService>>()),
                TokenRevocationProvider.Hybrid => new HybridTokenBlacklistService(
                    serviceProvider.GetRequiredService<IOptions<TokenRevocationOptions>>(),
                    serviceProvider.GetRequiredService<ILogger<HybridTokenBlacklistService>>(),
                    serviceProvider.GetService<IDistributedCache>()),
                _ => serviceProvider.GetRequiredService<InMemoryTokenBlacklistService>()
            };
        });

        return services;
    }

    private static void EnsureDistributedCache(IServiceCollection services, TokenRevocationOptions options)
    {
        var cacheAlreadyRegistered = services.Any(descriptor => descriptor.ServiceType == typeof(IDistributedCache));
        if (cacheAlreadyRegistered)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(options.RedisConnectionString))
        {
            throw new InvalidOperationException(
                "TokenRevocation:RedisConnectionString is required when Provider is Redis or Hybrid.");
        }

        services.AddStackExchangeRedisCache(cacheOptions =>
        {
            cacheOptions.Configuration = options.RedisConnectionString;
            cacheOptions.InstanceName = options.RedisInstanceName;
        });
    }
}
