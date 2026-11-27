using System.IO.Compression;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Service registration helpers for API hardening primitives.
/// </summary>
public static class ApiShieldPackServiceCollectionExtensions
{
    private static readonly string[] AdditionalCompressionMimeTypes =
    [
        "application/json",
        "application/problem+json",
        "text/json",
        "application/xml",
        "text/xml",
        "text/plain",
        "image/svg+xml"
    ];

    /// <summary>
    /// Registers response compression, CORS policies, and standardized validation problem details.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The application configuration.</param>
    /// <param name="environment">The hosting environment.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddApiShieldPack(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        ConfigureResponseCompression(services);
        ConfigureCors(services, configuration, environment);
        ConfigureApiBehavior(services);

        return services;
    }

    private static void ConfigureResponseCompression(IServiceCollection services)
    {
        services.AddResponseCompression(options =>
        {
            options.EnableForHttps = true;
            options.Providers.Add<BrotliCompressionProvider>();
            options.Providers.Add<GzipCompressionProvider>();
            options.MimeTypes = ResponseCompressionDefaults.MimeTypes.Concat(AdditionalCompressionMimeTypes);
        });

        services.Configure<BrotliCompressionProviderOptions>(options =>
        {
            options.Level = CompressionLevel.Fastest;
        });

        services.Configure<GzipCompressionProviderOptions>(options =>
        {
            options.Level = CompressionLevel.Fastest;
        });
    }

    private static void ConfigureCors(IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
    {
        var allowedOrigins = configuration
            .GetSection($"{ApiShieldPackDefaults.ConfigurationSectionName}:Cors:AllowedOrigins")
            .Get<string[]>() ?? Array.Empty<string>();

        if (!environment.IsDevelopment() && allowedOrigins.Length == 0)
        {
            throw new InvalidOperationException(
                "ApiShieldPack requires ApiShield:Cors:AllowedOrigins outside Development.");
        }

        services.AddCors(options =>
        {
            options.AddPolicy(ApiShieldPackDefaults.CorsPolicyName, policy =>
            {
                if (environment.IsDevelopment())
                {
                    policy
                        .AllowAnyOrigin()
                        .AllowAnyMethod()
                        .AllowAnyHeader()
                        .WithExposedHeaders("X-Correlation-Id", "X-Request-Id");
                    return;
                }

                policy
                    .WithOrigins(allowedOrigins)
                    .AllowAnyMethod()
                    .AllowAnyHeader()
                    .AllowCredentials()
                    .WithExposedHeaders("X-Correlation-Id", "X-Request-Id", "X-Pagination")
                    .SetPreflightMaxAge(TimeSpan.FromMinutes(10));
            });
        });
    }

    private static void ConfigureApiBehavior(IServiceCollection services)
    {
        services.Configure<ApiBehaviorOptions>(options =>
        {
            options.InvalidModelStateResponseFactory = context =>
            {
                var errors = context.ModelState
                    .Where(entry => entry.Value?.Errors.Count > 0)
                    .ToDictionary(
                        entry => entry.Key,
                        entry => entry.Value!.Errors.Select(error => error.ErrorMessage).ToArray());

                var problemDetails = new ValidationProblemDetails(errors)
                {
                    Type = "urn:cemsamy:api-shield-pack:validation-error",
                    Title = "Request validation failed.",
                    Status = StatusCodes.Status400BadRequest,
                    Instance = context.HttpContext.Request.Path
                };

                problemDetails.Extensions["traceId"] = context.HttpContext.TraceIdentifier;

                return new BadRequestObjectResult(problemDetails)
                {
                    ContentTypes = { "application/problem+json" }
                };
            };
        });
    }
}
