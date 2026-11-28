using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

internal sealed class TokenRevocationKitMarkerService;

internal sealed class KitOwnedRedisConnectionHolder : IDisposable, IAsyncDisposable
{
    private readonly IOptions<TokenRevocationOptions> _options;
    private readonly Lazy<IConnectionMultiplexer> _lazyMultiplexer;
    private int _disposed;

    public KitOwnedRedisConnectionHolder(IOptions<TokenRevocationOptions> options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _lazyMultiplexer = new Lazy<IConnectionMultiplexer>(() =>
        {
            var connectionString = _options.Value.RedisConnectionString;
            if (string.IsNullOrWhiteSpace(connectionString))
            {
                throw new InvalidOperationException(
                    "TokenRevocation:RedisConnectionString is required when UseExistingConnectionMultiplexer is false.");
            }

            return ConnectionMultiplexer.Connect(ParseConfigurationOptions(connectionString));
        }, LazyThreadSafetyMode.ExecutionAndPublication);
    }

    internal static ConfigurationOptions ParseConfigurationOptions(string connectionString)
    {
        var configOptions = ConfigurationOptions.Parse(connectionString);
        if (!connectionString.Contains("abortConnect", StringComparison.OrdinalIgnoreCase))
        {
            configOptions.AbortOnConnectFail = false;
        }

        return configOptions;
    }

    internal bool IsDisposed => Volatile.Read(ref _disposed) == 1;

    public IConnectionMultiplexer GetConnection()
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return _lazyMultiplexer.Value;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _lazyMultiplexer.IsValueCreated)
        {
            _lazyMultiplexer.Value.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _lazyMultiplexer.IsValueCreated)
        {
            await _lazyMultiplexer.Value.DisposeAsync().ConfigureAwait(false);
        }
    }
}

/// <summary>
/// Dependency-injection registration helpers for <see cref="Cemsamy.AspNetCore.TokenRevocationKit"/>.
/// </summary>
public static class TokenRevocationKitServiceCollectionExtensions
{
    /// <summary>
    /// Registers token revocation services bound from the <c>TokenRevocation</c> configuration section
    /// with optional programmatic configuration.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The application configuration.</param>
    /// <param name="configure">An optional delegate to further configure <see cref="TokenRevocationOptions"/>.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddTokenRevocationKit(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<TokenRevocationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.AddOptions<TokenRevocationOptions>()
            .Bind(configuration.GetSection(TokenRevocationOptions.SectionName));

        return AddTokenRevocationKitCore(services, configure);
    }

    /// <summary>
    /// Registers token revocation services using optional programmatic configuration.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">An optional delegate to configure <see cref="TokenRevocationOptions"/>.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddTokenRevocationKit(
        this IServiceCollection services,
        Action<TokenRevocationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddOptions<TokenRevocationOptions>();

        return AddTokenRevocationKitCore(services, configure);
    }

    private static IServiceCollection AddTokenRevocationKitCore(
        IServiceCollection services,
        Action<TokenRevocationOptions>? configure)
    {
        if (configure is not null)
        {
            services.Configure(configure);
        }

        services.TryAddSingleton<TokenRevocationKitMarkerService>();

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<TokenRevocationOptions>, TokenRevocationOptionsValidator>());

        services.AddOptions<TokenRevocationOptions>().ValidateOnStart();

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<InMemoryRevocationStore>();
        services.TryAddSingleton<KitOwnedRedisConnectionHolder>();

        services.TryAddSingleton<ITokenRevocationRedisStore>(serviceProvider =>
        {
            var options = serviceProvider.GetRequiredService<IOptions<TokenRevocationOptions>>().Value;
            var multiplexer = options.UseExistingConnectionMultiplexer
                ? serviceProvider.GetRequiredService<IConnectionMultiplexer>()
                : serviceProvider.GetRequiredService<KitOwnedRedisConnectionHolder>().GetConnection();

            return new StackExchangeRedisRevocationStore(multiplexer);
        });

        services.TryAddSingleton<InMemoryTokenBlacklistService>();
        services.TryAddSingleton<RedisTokenBlacklistService>();
        services.TryAddSingleton(serviceProvider => new HybridTokenBlacklistService(
            serviceProvider.GetRequiredService<InMemoryRevocationStore>(),
            serviceProvider.GetRequiredService<ITokenRevocationRedisStore>(),
            serviceProvider.GetRequiredService<IOptions<TokenRevocationOptions>>(),
            serviceProvider.GetRequiredService<TimeProvider>(),
            serviceProvider.GetRequiredService<ILogger<HybridTokenBlacklistService>>()));

        services.TryAddSingleton<ITokenBlacklistService>(serviceProvider =>
        {
            var options = serviceProvider.GetRequiredService<IOptions<TokenRevocationOptions>>().Value;

            return options.Provider switch
            {
                TokenRevocationProvider.InMemory => serviceProvider.GetRequiredService<InMemoryTokenBlacklistService>(),
                TokenRevocationProvider.Redis => serviceProvider.GetRequiredService<RedisTokenBlacklistService>(),
                TokenRevocationProvider.Hybrid => serviceProvider.GetRequiredService<HybridTokenBlacklistService>(),
                _ => throw new InvalidOperationException(
                    $"Unsupported TokenRevocationProvider value '{options.Provider}'.")
            };
        });

        return services;
    }
}
