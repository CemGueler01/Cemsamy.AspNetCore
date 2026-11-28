using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Middleware that applies configured HTTP security headers during <see cref="HttpResponse.OnStarting(Func{object, Task}, object)"/>
/// so endpoint-level header overrides (such as <c>Cache-Control</c>) are preserved and short-circuited responses still receive headers.
/// </summary>
public sealed class SecurityHeadersMiddleware
{
    private const string ReferrerPolicyHeader = "Referrer-Policy";
    private const string PermissionsPolicyHeader = "Permissions-Policy";
    private const string CrossOriginOpenerPolicyHeader = "Cross-Origin-Opener-Policy";
    private const string CrossOriginEmbedderPolicyHeader = "Cross-Origin-Embedder-Policy";
    private const string CrossOriginResourcePolicyHeader = "Cross-Origin-Resource-Policy";
    private const string XPermittedCrossDomainPoliciesHeader = "X-Permitted-Cross-Domain-Policies";

    private readonly RequestDelegate _next;
    private readonly IOptions<ApiShieldPackOptions> _options;
    private readonly IHostEnvironment? _environment;

    /// <summary>
    /// Initializes a new instance of the <see cref="SecurityHeadersMiddleware"/> class.
    /// </summary>
    /// <param name="next">The next middleware in the pipeline.</param>
    /// <param name="options">The API shield options.</param>
    /// <param name="environment">The optional hosting environment.</param>
    public SecurityHeadersMiddleware(
        RequestDelegate next,
        IOptions<ApiShieldPackOptions> options,
        IHostEnvironment? environment = null)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(options);

        _next = next;
        _options = options;
        _environment = environment;
    }

    /// <summary>
    /// Processes an HTTP request and registers security headers to be applied before response headers are sent.
    /// </summary>
    /// <param name="context">The HTTP context.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var security = _options.Value.SecurityHeaders;
        if (security.Enabled)
        {
            context.Response.OnStarting(static state =>
            {
                var (httpContext, headersOptions, hostEnvironment) = ((HttpContext, ApiShieldSecurityHeadersOptions, IHostEnvironment?))state;
                ApplyHeaders(httpContext, headersOptions, hostEnvironment);
                return Task.CompletedTask;
            }, (context, security, _environment));
        }

        return _next(context);
    }

    private static void ApplyHeaders(
        HttpContext context,
        ApiShieldSecurityHeadersOptions security,
        IHostEnvironment? environment)
    {
        var headers = context.Response.Headers;
        var preserve = security.PreserveExistingHeaders;

        if (security.RemovePoweredByHeader)
        {
            headers.Remove(HeaderNames.XPoweredBy);
        }

        SetHeader(headers, HeaderNames.XContentTypeOptions, security.XContentTypeOptions, preserve);
        SetHeader(headers, HeaderNames.XFrameOptions, security.XFrameOptions, preserve);
        SetHeader(headers, HeaderNames.XXSSProtection, security.XXssProtection, preserve);
        SetHeader(headers, ReferrerPolicyHeader, security.ReferrerPolicy, preserve);
        SetHeader(headers, PermissionsPolicyHeader, security.PermissionsPolicy, preserve);
        SetHeader(headers, CrossOriginOpenerPolicyHeader, security.CrossOriginOpenerPolicy, preserve);
        SetHeader(headers, CrossOriginEmbedderPolicyHeader, security.CrossOriginEmbedderPolicy, preserve);
        SetHeader(headers, CrossOriginResourcePolicyHeader, security.CrossOriginResourcePolicy, preserve);
        SetHeader(headers, XPermittedCrossDomainPoliciesHeader, security.XPermittedCrossDomainPolicies, preserve);
        SetHeader(headers, HeaderNames.CacheControl, security.CacheControl, preserve);

        var csp = BuildContentSecurityPolicy(context.Request.Path, security, environment);
        SetHeader(headers, HeaderNames.ContentSecurityPolicy, csp, preserve);

        foreach (var custom in security.CustomHeaders)
        {
            SetHeader(headers, custom.Key, custom.Value, preserve);
        }
    }

    private static void SetHeader(IHeaderDictionary headers, string headerName, string? value, bool preserveExisting)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        if (preserveExisting && headers.ContainsKey(headerName))
        {
            return;
        }

        headers[headerName] = value;
    }

    private static string? BuildContentSecurityPolicy(
        PathString requestPath,
        ApiShieldSecurityHeadersOptions security,
        IHostEnvironment? environment)
    {
        if (environment is not null &&
            environment.IsDevelopment() &&
            IsDevelopmentToolPath(requestPath, security.DevelopmentToolPathPrefixes))
        {
            return security.DevelopmentToolsContentSecurityPolicy;
        }

        return security.ApiContentSecurityPolicy;
    }

    private static bool IsDevelopmentToolPath(PathString requestPath, IList<string> prefixes)
    {
        for (var i = 0; i < prefixes.Count; i++)
        {
            var prefix = prefixes[i];
            if (requestPath.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
