using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpsPolicy;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.ApiShieldPack;

internal sealed class ApiShieldPackMarkerService;

/// <summary>
/// Service registration helpers for API hardening primitives.
/// </summary>
public static class ApiShieldPackServiceCollectionExtensions
{
    /// <summary>
    /// Registers API shield options bound from <see cref="ApiShieldPackDefaults.ConfigurationSectionName"/>,
    /// response compression, CORS, HSTS, forwarded headers, security headers, and standardized RFC 9110 ProblemDetails.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The application configuration.</param>
    /// <param name="configure">An optional delegate to further configure <see cref="ApiShieldPackOptions"/>.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddApiShieldPack(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<ApiShieldPackOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        var section = configuration.GetSection(ApiShieldPackDefaults.ConfigurationSectionName);
        services.AddOptions<ApiShieldPackOptions>().Bind(section);

        return AddApiShieldPackCore(services, configure);
    }

    /// <summary>
    /// Registers API shield services with default options and an optional configuration delegate.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">An optional delegate to configure <see cref="ApiShieldPackOptions"/>.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddApiShieldPack(
        this IServiceCollection services,
        Action<ApiShieldPackOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddOptions<ApiShieldPackOptions>();

        return AddApiShieldPackCore(services, configure);
    }

    private static IServiceCollection AddApiShieldPackCore(
        IServiceCollection services,
        Action<ApiShieldPackOptions>? configure)
    {
        services.TryAddSingleton(new ApiShieldPackMarkerService());

        if (configure is not null)
        {
            services.Configure(configure);
        }

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<ApiShieldPackOptions>, ApiShieldPackOptionsValidator>());
        services.AddOptions<ApiShieldPackOptions>().ValidateOnStart();

        services.AddResponseCompression();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<ResponseCompressionOptions>, ConfigureApiShieldResponseCompressionOptions>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<BrotliCompressionProviderOptions>, ConfigureApiShieldBrotliOptions>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<GzipCompressionProviderOptions>, ConfigureApiShieldGzipOptions>());

        services.AddCors();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<CorsOptions>, ConfigureApiShieldCorsOptions>());

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<HstsOptions>, ConfigureApiShieldHstsOptions>());

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<ForwardedHeadersOptions>, ConfigureApiShieldForwardedHeadersOptions>());

        services.AddProblemDetails();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<ProblemDetailsOptions>, ConfigureApiShieldProblemDetailsOptions>());
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IConfigureOptions<ApiBehaviorOptions>, ConfigureApiShieldApiBehaviorOptions>());

        return services;
    }

    private sealed class ConfigureApiShieldResponseCompressionOptions(IOptions<ApiShieldPackOptions> shieldOptions)
        : IConfigureOptions<ResponseCompressionOptions>
    {
        public void Configure(ResponseCompressionOptions options)
        {
            var compression = shieldOptions.Value.Compression;
            options.EnableForHttps = compression.EnableForHttps;

            if (!compression.Enabled)
            {
                return;
            }

            options.Providers.Add<BrotliCompressionProvider>();
            options.Providers.Add<GzipCompressionProvider>();

            var baseMimeTypes = options.MimeTypes.Any()
                ? options.MimeTypes
                : ResponseCompressionDefaults.MimeTypes;

            options.MimeTypes = baseMimeTypes
                .Concat(compression.AdditionalMimeTypes)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
    }

    private sealed class ConfigureApiShieldBrotliOptions(IOptions<ApiShieldPackOptions> shieldOptions)
        : IConfigureOptions<BrotliCompressionProviderOptions>
    {
        public void Configure(BrotliCompressionProviderOptions options)
        {
            options.Level = shieldOptions.Value.Compression.BrotliLevel;
        }
    }

    private sealed class ConfigureApiShieldGzipOptions(IOptions<ApiShieldPackOptions> shieldOptions)
        : IConfigureOptions<GzipCompressionProviderOptions>
    {
        public void Configure(GzipCompressionProviderOptions options)
        {
            options.Level = shieldOptions.Value.Compression.GzipLevel;
        }
    }

    private sealed class ConfigureApiShieldCorsOptions(
        IOptions<ApiShieldPackOptions> shieldOptions,
        IHostEnvironment? environment = null)
        : IConfigureOptions<CorsOptions>
    {
        public void Configure(CorsOptions options)
        {
            var cors = shieldOptions.Value.Cors;
            if (!cors.Enabled)
            {
                return;
            }

            var isDevelopment = environment?.IsDevelopment() ?? false;

            options.AddPolicy(ApiShieldPackDefaults.CorsPolicyName, policy =>
            {
                if (cors.AllowedOrigins.Count == 1 &&
                    string.Equals(cors.AllowedOrigins[0], "*", StringComparison.Ordinal))
                {
                    policy.AllowAnyOrigin();
                }
                else if (cors.AllowedOrigins.Count > 0)
                {
                    policy.WithOrigins([.. cors.AllowedOrigins]);
                }
                else if (isDevelopment)
                {
                    policy.AllowAnyOrigin();
                }

                if (cors.AllowedMethods.Count > 0)
                {
                    policy.WithMethods([.. cors.AllowedMethods]);
                }
                else
                {
                    policy.AllowAnyMethod();
                }

                if (cors.AllowedHeaders.Count > 0)
                {
                    policy.WithHeaders([.. cors.AllowedHeaders]);
                }
                else
                {
                    policy.AllowAnyHeader();
                }

                if (cors.AllowCredentials)
                {
                    policy.AllowCredentials();
                }

                if (cors.ExposedHeaders.Count > 0)
                {
                    policy.WithExposedHeaders([.. cors.ExposedHeaders]);
                }

                if (cors.PreflightMaxAge is { } maxAge)
                {
                    policy.SetPreflightMaxAge(maxAge);
                }
            });
        }
    }

    private sealed class ConfigureApiShieldHstsOptions(IOptions<ApiShieldPackOptions> shieldOptions)
        : IConfigureOptions<HstsOptions>
    {
        public void Configure(HstsOptions options)
        {
            var hsts = shieldOptions.Value.Hsts;
            if (!hsts.Enabled)
            {
                return;
            }

            options.MaxAge = hsts.MaxAge;
            options.IncludeSubDomains = hsts.IncludeSubDomains;
            options.Preload = hsts.Preload;

            foreach (var host in hsts.ExcludedHosts)
            {
                options.ExcludedHosts.Add(host);
            }
        }
    }

    private sealed class ConfigureApiShieldForwardedHeadersOptions(IOptions<ApiShieldPackOptions> shieldOptions)
        : IConfigureOptions<ForwardedHeadersOptions>
    {
        public void Configure(ForwardedHeadersOptions options)
        {
            var forwarded = shieldOptions.Value.ForwardedHeaders;
            if (!forwarded.Enabled)
            {
                return;
            }

            options.ForwardedHeaders = forwarded.ForwardedHeaders;
            options.ForwardLimit = forwarded.ForwardLimit;

            if (forwarded.TrustAllProxies)
            {
                options.KnownProxies.Clear();
                options.KnownIPNetworks.Clear();
                return;
            }

            foreach (var proxy in forwarded.KnownProxies)
            {
                if (IPAddress.TryParse(proxy, out var ipAddress))
                {
                    options.KnownProxies.Add(ipAddress);
                }
            }

            foreach (var network in forwarded.KnownNetworks)
            {
                if (IPNetwork.TryParse(network, out var ipNetwork))
                {
                    options.KnownIPNetworks.Add(ipNetwork);
                }
            }
        }
    }

    private sealed class ConfigureApiShieldProblemDetailsOptions(IOptions<ApiShieldPackOptions> shieldOptions)
        : IConfigureOptions<ProblemDetailsOptions>
    {
        public void Configure(ProblemDetailsOptions options)
        {
            var problemConfig = shieldOptions.Value.ProblemDetails;
            if (!problemConfig.Enabled)
            {
                return;
            }

            var previous = options.CustomizeProblemDetails;
            options.CustomizeProblemDetails = context =>
            {
                previous?.Invoke(context);

                var httpContext = context.HttpContext;
                var problemDetails = context.ProblemDetails;

                if (string.IsNullOrEmpty(problemDetails.Instance) ||
                    (httpContext.Request.PathBase.HasValue &&
                     string.Equals(problemDetails.Instance, httpContext.Request.Path.Value, StringComparison.Ordinal)))
                {
                    problemDetails.Instance = httpContext.Request.PathBase.Add(httpContext.Request.Path).Value;
                }

                if (problemDetails is HttpValidationProblemDetails or ValidationProblemDetails)
                {
                    if (string.IsNullOrEmpty(problemDetails.Type) ||
                        string.Equals(problemDetails.Type, ApiShieldPackDefaults.DefaultValidationProblemType, StringComparison.Ordinal))
                    {
                        problemDetails.Type = problemConfig.ValidationProblemType;
                    }
                }

                if (problemConfig.IncludeTraceId)
                {
                    var traceId = Activity.Current?.Id ?? httpContext.TraceIdentifier;
                    problemDetails.Extensions[problemConfig.TraceIdExtensionKey] = traceId;
                }
            };
        }
    }

    private sealed class ConfigureApiShieldApiBehaviorOptions(IOptions<ApiShieldPackOptions> shieldOptions)
        : IConfigureOptions<ApiBehaviorOptions>
    {
        public void Configure(ApiBehaviorOptions options)
        {
            var problemConfig = shieldOptions.Value.ProblemDetails;
            if (!problemConfig.Enabled)
            {
                return;
            }

            options.InvalidModelStateResponseFactory = context =>
            {
                var httpContext = context.HttpContext;

                var problemDetails = new ValidationProblemDetails(context.ModelState)
                {
                    Type = problemConfig.ValidationProblemType,
                    Title = problemConfig.ValidationProblemTitle,
                    Status = StatusCodes.Status400BadRequest,
                    Instance = httpContext.Request.PathBase.Add(httpContext.Request.Path).Value
                };

                if (problemConfig.IncludeTraceId)
                {
                    var traceId = Activity.Current?.Id ?? httpContext.TraceIdentifier;
                    problemDetails.Extensions[problemConfig.TraceIdExtensionKey] = traceId;
                }

                return new BadRequestObjectResult(problemDetails)
                {
                    ContentTypes = { "application/problem+json" }
                };
            };
        }
    }
}
