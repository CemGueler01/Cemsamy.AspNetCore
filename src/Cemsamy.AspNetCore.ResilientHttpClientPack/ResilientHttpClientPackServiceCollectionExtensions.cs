using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Service registration helpers for <c>Cemsamy.AspNetCore.ResilientHttpClientPack</c>.
/// </summary>
public static class ResilientHttpClientPackServiceCollectionExtensions
{
    /// <summary>
    /// Registers resilient named HTTP clients using default options and optional programmatic overrides.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">An optional delegate to configure <see cref="ResilientHttpClientPackOptions"/>.</param>
    /// <returns>The updated <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddResilientHttpClientPack(
        this IServiceCollection services,
        Action<ResilientHttpClientPackOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var initialOptions = new ResilientHttpClientPackOptions();
        configure?.Invoke(initialOptions);

        RegisterPackOptionsValidation(services);

        var packOptionsBuilder = services.AddOptions<ResilientHttpClientPackOptions>();
        if (configure is not null)
        {
            packOptionsBuilder.Configure(configure);
        }

        packOptionsBuilder.ValidateOnStart();

        if (initialOptions.RegisterDefaultClients)
        {
            var authSnapshot = CloneClientOptions(initialOptions.ExternalAuth, ResilientHttpClientProfile.FastFail);
            services.AddHttpClient(ResilientHttpClientNames.ExternalAuth)
                .AddToolkitResilience(authSnapshot.Profile, opts => opts.CopyFrom(authSnapshot));

            var apiSnapshot = CloneClientOptions(initialOptions.ExternalApi, ResilientHttpClientProfile.Standard);
            services.AddHttpClient(ResilientHttpClientNames.ExternalApi)
                .AddToolkitResilience(apiSnapshot.Profile, opts => opts.CopyFrom(apiSnapshot));
        }

        foreach (var (clientName, clientOptions) in initialOptions.Clients)
        {
            if (!ShouldRegisterCustomClient(clientName, initialOptions.RegisterDefaultClients))
            {
                continue;
            }

            var clientSnapshot = CloneClientOptions(clientOptions, clientOptions?.Profile ?? ResilientHttpClientProfile.Standard);
            services.AddHttpClient(clientName)
                .AddToolkitResilience(clientSnapshot.Profile, opts => opts.CopyFrom(clientSnapshot));
        }

        return services;
    }

    /// <summary>
    /// Registers resilient named HTTP clients bound from <see cref="IConfiguration"/> with optional programmatic overrides.
    /// Supports dynamic pipeline reloads when configuration changes.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The application configuration root or parent section.</param>
    /// <param name="sectionName">
    /// The configuration section name. Defaults to <see cref="ResilientHttpClientPackOptions.DefaultSectionName"/>.
    /// </param>
    /// <param name="configure">An optional delegate applied after configuration binding.</param>
    /// <returns>The updated <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddResilientHttpClientPack(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = ResilientHttpClientPackOptions.DefaultSectionName,
        Action<ResilientHttpClientPackOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);

        IConfigurationSection section = configuration.GetSection(sectionName);

        var initialOptions = new ResilientHttpClientPackOptions();
        BindPackOptions(section, initialOptions, configure);

        RegisterPackOptionsValidation(services);

        services.AddSingleton<IOptionsChangeTokenSource<ResilientHttpClientPackOptions>>(
            new ConfigurationChangeTokenSource<ResilientHttpClientPackOptions>(Options.DefaultName, section));

        services.AddOptions<ResilientHttpClientPackOptions>()
            .Configure(options => BindPackOptions(section, options, configure))
            .ValidateOnStart();

        if (initialOptions.RegisterDefaultClients)
        {
            RegisterReloadableClient(
                services,
                section,
                ResilientHttpClientNames.ExternalAuth,
                isDefaultClient: true,
                ResilientHttpClientProfile.FastFail,
                configure);

            RegisterReloadableClient(
                services,
                section,
                ResilientHttpClientNames.ExternalApi,
                isDefaultClient: true,
                ResilientHttpClientProfile.Standard,
                configure);
        }

        foreach (string clientName in initialOptions.Clients.Keys)
        {
            if (!ShouldRegisterCustomClient(clientName, initialOptions.RegisterDefaultClients))
            {
                continue;
            }

            RegisterReloadableClient(
                services,
                section,
                clientName,
                isDefaultClient: false,
                ResilientHttpClientProfile.Standard,
                configure);
        }

        return services;
    }

    private static void RegisterPackOptionsValidation(IServiceCollection services)
    {
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<ResilientHttpClientPackOptions>, ResilientHttpClientPackOptionsValidator>());
    }

    private static void RegisterReloadableClient(
        IServiceCollection services,
        IConfigurationSection section,
        string clientName,
        bool isDefaultClient,
        ResilientHttpClientProfile defaultProfile,
        Action<ResilientHttpClientPackOptions>? configure)
    {
        services.AddSingleton<IOptionsChangeTokenSource<ResilientHttpClientOptions>>(
            new ConfigurationChangeTokenSource<ResilientHttpClientOptions>(clientName, section));

        services.AddHttpClient(clientName)
            .AddToolkitResilience(defaultProfile, opts =>
            {
                var packSnapshot = new ResilientHttpClientPackOptions();
                BindPackOptions(section, packSnapshot, configure);

                ResilientHttpClientOptions? resolved = isDefaultClient
                    ? (string.Equals(clientName, ResilientHttpClientNames.ExternalAuth, StringComparison.OrdinalIgnoreCase)
                        ? packSnapshot.ExternalAuth
                        : packSnapshot.ExternalApi)
                    : (packSnapshot.Clients.TryGetValue(clientName, out var configuredClient)
                        ? configuredClient
                        : null);

                if (resolved is not null)
                {
                    opts.CopyFrom(resolved);
                }
            });
    }

    private static void BindPackOptions(
        IConfigurationSection section,
        ResilientHttpClientPackOptions target,
        Action<ResilientHttpClientPackOptions>? configure)
    {
        target.CopyFrom(new ResilientHttpClientPackOptions());

        if (bool.TryParse(section[nameof(ResilientHttpClientPackOptions.RegisterDefaultClients)], out bool registerDefaults))
        {
            target.RegisterDefaultClients = registerDefaults;
        }

        IConfigurationSection authSection = section.GetSection(nameof(ResilientHttpClientPackOptions.ExternalAuth));
        if (authSection.Exists())
        {
            BindClientSection(authSection, target.ExternalAuth, ResilientHttpClientProfile.FastFail);
        }

        IConfigurationSection apiSection = section.GetSection(nameof(ResilientHttpClientPackOptions.ExternalApi));
        if (apiSection.Exists())
        {
            BindClientSection(apiSection, target.ExternalApi, ResilientHttpClientProfile.Standard);
        }

        IConfigurationSection clientsSection = section.GetSection(nameof(ResilientHttpClientPackOptions.Clients));
        foreach (IConfigurationSection clientSection in clientsSection.GetChildren())
        {
            var clientOptions = new ResilientHttpClientOptions();
            BindClientSection(clientSection, clientOptions, ResilientHttpClientProfile.Standard);
            target.Clients[clientSection.Key] = clientOptions;
        }

        configure?.Invoke(target);
    }

    private static void BindClientSection(
        IConfigurationSection clientSection,
        ResilientHttpClientOptions target,
        ResilientHttpClientProfile defaultProfile)
    {
        ResilientHttpClientProfile profile = defaultProfile;
        string? configuredProfile = clientSection[nameof(ResilientHttpClientOptions.Profile)];
        if (!string.IsNullOrWhiteSpace(configuredProfile) &&
            Enum.TryParse<ResilientHttpClientProfile>(configuredProfile, ignoreCase: true, out var parsedProfile) &&
            Enum.IsDefined(parsedProfile))
        {
            profile = parsedProfile;
        }

        target.CopyFrom(ResilientHttpClientOptions.CreatePreset(profile));
        clientSection.Bind(target);
    }

    private static bool ShouldRegisterCustomClient(string clientName, bool registerDefaultClients)
    {
        if (string.IsNullOrWhiteSpace(clientName))
        {
            return false;
        }

        if (registerDefaultClients &&
            (string.Equals(clientName, ResilientHttpClientNames.ExternalAuth, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(clientName, ResilientHttpClientNames.ExternalApi, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        return true;
    }

    private static ResilientHttpClientOptions CloneClientOptions(
        ResilientHttpClientOptions? source,
        ResilientHttpClientProfile fallbackProfile)
    {
        var effectiveProfile = source is not null && Enum.IsDefined(source.Profile)
            ? source.Profile
            : fallbackProfile;

        var copy = ResilientHttpClientOptions.CreatePreset(effectiveProfile);
        if (source is not null)
        {
            copy.CopyFrom(source);
        }

        return copy;
    }
}
