using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Middleware helpers for API hardening primitives.
/// </summary>
public static class ApiShieldPackApplicationBuilderExtensions
{
    /// <summary>
    /// Registers response compression, CORS, and security headers middleware on the application pipeline.
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The updated application builder.</returns>
    public static IApplicationBuilder UseApiShieldPack(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        var environment = app.ApplicationServices.GetRequiredService<IHostEnvironment>();

        app.UseResponseCompression();
        app.UseCors(ApiShieldPackDefaults.CorsPolicyName);

        app.Use(async (context, next) =>
        {
            var headers = context.Response.Headers;
            var path = context.Request.Path.Value?.ToLowerInvariant() ?? string.Empty;

            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["X-XSS-Protection"] = "1; mode=block";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["Permissions-Policy"] =
                "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Cross-Origin-Resource-Policy"] = "same-origin";

            if (!headers.ContainsKey("Cache-Control"))
            {
                headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
            }

            headers["Content-Security-Policy"] = BuildContentSecurityPolicy(environment, path);

            await next();
        });

        return app;
    }

    private static string BuildContentSecurityPolicy(IHostEnvironment environment, string requestPath)
    {
        if (environment.IsDevelopment() && IsDevelopmentToolPath(requestPath))
        {
            return "default-src 'self'; " +
                   "script-src 'self' 'unsafe-inline' 'unsafe-eval'; " +
                   "style-src 'self' 'unsafe-inline'; " +
                   "img-src 'self' data: https:; " +
                   "font-src 'self' data:; " +
                   "frame-ancestors 'none'";
        }

        return "default-src 'none'; frame-ancestors 'none'";
    }

    private static bool IsDevelopmentToolPath(string requestPath)
    {
        return requestPath.StartsWith("/swagger", StringComparison.Ordinal) ||
               requestPath.StartsWith("/scalar", StringComparison.Ordinal) ||
               requestPath.StartsWith("/api-docs", StringComparison.Ordinal) ||
               requestPath.StartsWith("/hangfire", StringComparison.Ordinal);
    }
}
