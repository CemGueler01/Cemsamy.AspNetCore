using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

internal sealed class JwtSecurityCoreMarkerService;

/// <summary>
/// Dependency-injection registration helpers for <see cref="Cemsamy.AspNetCore.JwtSecurityCore"/>.
/// </summary>
public static class JwtSecurityCoreServiceCollectionExtensions
{
    /// <summary>
    /// Registers JWT authentication, authorization, Argon2id password hashing, and token generation services
    /// bound from <see cref="IConfiguration"/> with optional configuration delegates.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The application configuration.</param>
    /// <param name="configureJwt">An optional delegate to further configure <see cref="JwtSecurityOptions"/>.</param>
    /// <param name="configureArgon2">An optional delegate to configure <see cref="Argon2Options"/>.</param>
    /// <param name="configureJwtBearer">An optional delegate to configure <see cref="JwtBearerOptions"/> (for example, event hooks).</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddJwtSecurityCore(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<JwtSecurityOptions>? configureJwt = null,
        Action<Argon2Options>? configureArgon2 = null,
        Action<JwtBearerOptions>? configureJwtBearer = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.AddOptions<JwtSecurityOptions>()
            .Bind(configuration.GetSection(JwtSecurityOptions.SectionName));
        services.AddOptions<Argon2Options>()
            .Bind(configuration.GetSection(Argon2Options.SectionName));

        return AddJwtSecurityCoreInternal(services, configureJwt, configureArgon2, configureJwtBearer);
    }

    /// <summary>
    /// Registers JWT authentication, authorization, Argon2id password hashing, and token generation services
    /// using configuration delegates.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configureJwt">The delegate to configure <see cref="JwtSecurityOptions"/>.</param>
    /// <param name="configureArgon2">An optional delegate to configure <see cref="Argon2Options"/>.</param>
    /// <param name="configureJwtBearer">An optional delegate to configure <see cref="JwtBearerOptions"/> (for example, event hooks).</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddJwtSecurityCore(
        this IServiceCollection services,
        Action<JwtSecurityOptions> configureJwt,
        Action<Argon2Options>? configureArgon2 = null,
        Action<JwtBearerOptions>? configureJwtBearer = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureJwt);

        services.AddOptions<JwtSecurityOptions>();
        services.AddOptions<Argon2Options>();

        return AddJwtSecurityCoreInternal(services, configureJwt, configureArgon2, configureJwtBearer);
    }

    private static IServiceCollection AddJwtSecurityCoreInternal(
        IServiceCollection services,
        Action<JwtSecurityOptions>? configureJwt,
        Action<Argon2Options>? configureArgon2,
        Action<JwtBearerOptions>? configureJwtBearer)
    {
        if (configureJwt is not null)
        {
            services.Configure(configureJwt);
        }

        if (configureArgon2 is not null)
        {
            services.Configure(configureArgon2);
        }

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<JwtSecurityOptions>, JwtSecurityOptionsValidator>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<Argon2Options>, Argon2OptionsValidator>());

        services.AddOptions<JwtSecurityOptions>().ValidateOnStart();
        services.AddOptions<Argon2Options>().ValidateOnStart();

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(sp => new JwtTokenValidationParametersFactory(
            sp.GetRequiredService<IOptionsMonitor<JwtSecurityOptions>>(),
            sp.GetRequiredService<TimeProvider>()));

        services.TryAddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        services.TryAddSingleton<IJwtTokenService>(sp => new JwtTokenService(
            sp.GetRequiredService<JwtTokenValidationParametersFactory>(),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<JwtTokenService>>()));

        if (services.All(static descriptor => descriptor.ServiceType != typeof(JwtSecurityCoreMarkerService)))
        {
            services.AddSingleton(new JwtSecurityCoreMarkerService());
            services.AddAuthentication()
                .AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, static _ => { });

            services.AddSingleton<IConfigureOptions<AuthenticationOptions>>(sp =>
                new ConfigureJwtAuthenticationOptions(sp.GetRequiredService<IOptions<JwtSecurityOptions>>()));

            services.AddSingleton<IConfigureOptions<JwtBearerOptions>>(sp =>
                new ConfigureJwtBearerOptions(
                    sp.GetRequiredService<JwtTokenValidationParametersFactory>(),
                    sp.GetRequiredService<TimeProvider>()));
        }

        if (configureJwtBearer is not null)
        {
            services.AddSingleton<IConfigureOptions<JwtBearerOptions>>(sp =>
                new DelegateConfigureJwtBearerOptions(
                    sp.GetRequiredService<IOptionsMonitor<JwtSecurityOptions>>(),
                    configureJwtBearer));
        }

        services.AddAuthorization();

        return services;
    }

    private sealed class ConfigureJwtAuthenticationOptions(IOptions<JwtSecurityOptions> jwtOptions)
        : IConfigureOptions<AuthenticationOptions>
    {
        public void Configure(AuthenticationOptions options)
        {
            var jwt = jwtOptions.Value;
            if (!string.IsNullOrWhiteSpace(jwt.AuthenticationScheme) &&
                !options.SchemeMap.ContainsKey(jwt.AuthenticationScheme))
            {
                options.AddScheme<JwtBearerHandler>(jwt.AuthenticationScheme, displayName: null);
            }

            if (!jwt.ConfigureDefaultAuthenticationScheme)
            {
                return;
            }

            options.DefaultAuthenticateScheme ??= jwt.AuthenticationScheme;
            options.DefaultChallengeScheme ??= jwt.AuthenticationScheme;
            options.DefaultScheme ??= jwt.AuthenticationScheme;
        }
    }

    private sealed class ConfigureJwtBearerOptions(
        JwtTokenValidationParametersFactory validationFactory,
        TimeProvider timeProvider)
        : IConfigureNamedOptions<JwtBearerOptions>
    {
        public void Configure(string? name, JwtBearerOptions options)
        {
            var jwt = validationFactory.CurrentOptions;
            var isTargetScheme =
                string.Equals(name, jwt.AuthenticationScheme, StringComparison.Ordinal) ||
                (string.IsNullOrEmpty(name) && string.Equals(jwt.AuthenticationScheme, JwtBearerDefaults.AuthenticationScheme, StringComparison.Ordinal));

            if (!isTargetScheme)
            {
                return;
            }

            options.RequireHttpsMetadata = jwt.RequireHttpsMetadata;
            options.IncludeErrorDetails = jwt.IncludeErrorDetails;
            options.SaveToken = jwt.SaveToken;
            options.MapInboundClaims = jwt.MapInboundClaims;
            options.TimeProvider = timeProvider;
            options.TokenValidationParameters = validationFactory.CreateAccessTokenValidationParameters();
        }

        public void Configure(JwtBearerOptions options) => Configure(Options.DefaultName, options);
    }

    private sealed class DelegateConfigureJwtBearerOptions(
        IOptionsMonitor<JwtSecurityOptions> optionsMonitor,
        Action<JwtBearerOptions> configure)
        : IConfigureNamedOptions<JwtBearerOptions>
    {
        public void Configure(string? name, JwtBearerOptions options)
        {
            var jwt = optionsMonitor.CurrentValue;
            var isTargetScheme =
                string.Equals(name, jwt.AuthenticationScheme, StringComparison.Ordinal) ||
                (string.IsNullOrEmpty(name) && string.Equals(jwt.AuthenticationScheme, JwtBearerDefaults.AuthenticationScheme, StringComparison.Ordinal));

            if (isTargetScheme)
            {
                configure(options);
            }
        }

        public void Configure(JwtBearerOptions options) => Configure(Options.DefaultName, options);
    }
}
