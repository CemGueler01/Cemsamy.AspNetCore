using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Application pipeline helpers for API hardening primitives.
/// </summary>
public static class ApiShieldPackApplicationBuilderExtensions
{
    /// <summary>
    /// Adds the API shield middleware pipeline in hardened order:
    /// ForwardedHeaders (if enabled) -> ExceptionHandler/StatusCodePages (if enabled) ->
    /// HSTS (outside Development, if enabled) -> <see cref="SecurityHeadersMiddleware"/> ->
    /// ResponseCompression (if enabled) -> CORS (if enabled).
    /// </summary>
    /// <param name="app">The application builder.</param>
    /// <returns>The updated application builder.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when <c>AddApiShieldPack</c> was not called on the service collection prior to <see cref="UseApiShieldPack"/>.
    /// </exception>
    public static IApplicationBuilder UseApiShieldPack(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        if (app.ApplicationServices.GetService<ApiShieldPackMarkerService>() is null)
        {
            throw new InvalidOperationException(
                "ApiShieldPack services have not been registered. Call services.AddApiShieldPack(...) before app.UseApiShieldPack().");
        }

        var options = app.ApplicationServices.GetRequiredService<IOptions<ApiShieldPackOptions>>().Value;
        var environment = app.ApplicationServices.GetService<IHostEnvironment>();
        var isDevelopment = environment?.IsDevelopment() ?? false;

        if (options.ForwardedHeaders.Enabled)
        {
            app.UseForwardedHeaders();
        }

        if (options.ProblemDetails.Enabled)
        {
            if (options.ProblemDetails.EnableExceptionHandler)
            {
                app.UseExceptionHandler();
            }

            if (options.ProblemDetails.EnableStatusCodePages)
            {
                app.UseStatusCodePages();
            }
        }

        if (options.Hsts.Enabled && (options.Hsts.IncludeInDevelopment || !isDevelopment))
        {
            app.UseHsts();
        }

        if (options.SecurityHeaders.Enabled)
        {
            app.UseMiddleware<SecurityHeadersMiddleware>();
        }

        if (options.Compression.Enabled)
        {
            app.UseResponseCompression();
        }

        if (options.Cors.Enabled)
        {
            app.UseCors(ApiShieldPackDefaults.CorsPolicyName);
        }

        return app;
    }
}
