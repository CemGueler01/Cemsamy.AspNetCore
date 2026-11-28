using System.IO.Compression;
using Microsoft.AspNetCore.HttpOverrides;

namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Root configuration options for <c>Cemsamy.AspNetCore.ApiShieldPack</c>.
/// </summary>
public sealed class ApiShieldPackOptions
{
    /// <summary>
    /// Gets or sets response compression options.
    /// </summary>
    public ApiShieldCompressionOptions Compression { get; set; } = new();

    /// <summary>
    /// Gets or sets CORS policy options.
    /// </summary>
    public ApiShieldCorsOptions Cors { get; set; } = new();

    /// <summary>
    /// Gets or sets HTTP security header options.
    /// </summary>
    public ApiShieldSecurityHeadersOptions SecurityHeaders { get; set; } = new();

    /// <summary>
    /// Gets or sets HTTP Strict Transport Security (HSTS) options.
    /// </summary>
    public ApiShieldHstsOptions Hsts { get; set; } = new();

    /// <summary>
    /// Gets or sets standardized RFC 9110 <c>ProblemDetails</c> options.
    /// </summary>
    public ApiShieldProblemDetailsOptions ProblemDetails { get; set; } = new();

    /// <summary>
    /// Gets or sets opt-in reverse proxy forwarded headers options.
    /// </summary>
    public ApiShieldForwardedHeadersOptions ForwardedHeaders { get; set; } = new();
}

/// <summary>
/// Response compression options with safe BREACH-mitigated defaults.
/// </summary>
public sealed class ApiShieldCompressionOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether response compression middleware is enabled.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether compression is enabled for HTTPS requests.
    /// Defaults to <see langword="false"/> to mitigate BREACH side-channel attacks.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1805:Do not initialize unnecessarily", Justification = "Explicit false default required by ASP-R09-HTTPS-COMPRESSION-DEFAULT-FALSE contract for BREACH mitigation.")]
    public bool EnableForHttps { get; set; } = false;

    /// <summary>
    /// Gets or sets the Brotli compression level. Defaults to <see cref="CompressionLevel.Fastest"/>.
    /// </summary>
    public CompressionLevel BrotliLevel { get; set; } = CompressionLevel.Fastest;

    /// <summary>
    /// Gets or sets the Gzip compression level. Defaults to <see cref="CompressionLevel.Fastest"/>.
    /// </summary>
    public CompressionLevel GzipLevel { get; set; } = CompressionLevel.Fastest;

    /// <summary>
    /// Gets additional MIME types appended to <c>ResponseCompressionDefaults.MimeTypes</c>.
    /// Defaults to <c>application/problem+json</c> and <c>image/svg+xml</c>.
    /// </summary>
    public IList<string> AdditionalMimeTypes { get; } =
    [
        "application/problem+json",
        "image/svg+xml"
    ];
}

/// <summary>
/// CORS policy configuration options.
/// </summary>
public sealed class ApiShieldCorsOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether the API shield CORS policy is enabled.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Gets the allowed CORS origins. Outside Development, at least one origin is required when CORS is enabled.
    /// In Development, configured origins are honored; if empty, any origin is permitted unless <see cref="AllowCredentials"/> is <see langword="true"/>.
    /// </summary>
    public IList<string> AllowedOrigins { get; } = [];

    /// <summary>
    /// Gets the allowed HTTP methods. When empty, all HTTP methods are permitted.
    /// </summary>
    public IList<string> AllowedMethods { get; } = [];

    /// <summary>
    /// Gets the allowed request headers. When empty, all request headers are permitted.
    /// </summary>
    public IList<string> AllowedHeaders { get; } = [];

    /// <summary>
    /// Gets the response headers exposed to browser clients.
    /// Defaults to <c>X-Correlation-Id</c>, <c>X-Request-Id</c>, and <c>X-Pagination</c>.
    /// </summary>
    public IList<string> ExposedHeaders { get; } =
    [
        "X-Correlation-Id",
        "X-Request-Id",
        "X-Pagination"
    ];

    /// <summary>
    /// Gets or sets a value indicating whether credentials are allowed.
    /// Defaults to <see langword="false"/> (explicit opt-in).
    /// </summary>
    public bool AllowCredentials { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether non-HTTPS origins are permitted with <see cref="AllowCredentials"/> outside Development.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool AllowNonHttpsOriginsWithCredentials { get; set; }

    /// <summary>
    /// Gets or sets the preflight cache duration (<c>Access-Control-Max-Age</c>).
    /// Defaults to 10 minutes across all environments.
    /// </summary>
    public TimeSpan? PreflightMaxAge { get; set; } = TimeSpan.FromMinutes(10);
}

/// <summary>
/// Security response header configuration options.
/// </summary>
public sealed class ApiShieldSecurityHeadersOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether security headers middleware is enabled.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether existing response headers (such as endpoint <c>Cache-Control</c>) are preserved.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool PreserveExistingHeaders { get; set; } = true;

    /// <summary>
    /// Gets or sets the <c>X-Content-Type-Options</c> header value, or <see langword="null"/> to omit.
    /// Defaults to <c>nosniff</c>.
    /// </summary>
    public string? XContentTypeOptions { get; set; } = "nosniff";

    /// <summary>
    /// Gets or sets the <c>X-Frame-Options</c> header value, or <see langword="null"/> to omit.
    /// Defaults to <c>DENY</c>.
    /// </summary>
    public string? XFrameOptions { get; set; } = "DENY";

    /// <summary>
    /// Gets or sets the <c>X-XSS-Protection</c> header value.
    /// Must be <see langword="null"/>, empty, or <c>"0"</c>. Defaults to <c>"0"</c>.
    /// </summary>
    public string? XXssProtection { get; set; } = "0";

    /// <summary>
    /// Gets or sets the <c>Referrer-Policy</c> header value, or <see langword="null"/> to omit.
    /// Defaults to <c>strict-origin-when-cross-origin</c>.
    /// </summary>
    public string? ReferrerPolicy { get; set; } = "strict-origin-when-cross-origin";

    /// <summary>
    /// Gets or sets the <c>Permissions-Policy</c> header value, or <see langword="null"/> to omit.
    /// </summary>
    public string? PermissionsPolicy { get; set; } =
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";

    /// <summary>
    /// Gets or sets the <c>Cross-Origin-Opener-Policy</c> header value, or <see langword="null"/> to omit.
    /// Defaults to <c>same-origin</c>.
    /// </summary>
    public string? CrossOriginOpenerPolicy { get; set; } = "same-origin";

    /// <summary>
    /// Gets or sets the <c>Cross-Origin-Embedder-Policy</c> header value, or <see langword="null"/> to omit.
    /// Defaults to <see langword="null"/>.
    /// </summary>
    public string? CrossOriginEmbedderPolicy { get; set; }

    /// <summary>
    /// Gets or sets the <c>Cross-Origin-Resource-Policy</c> header value (<c>same-origin</c>, <c>same-site</c>, <c>cross-origin</c>, or <see langword="null"/> to omit).
    /// Defaults to <c>same-origin</c>.
    /// </summary>
    public string? CrossOriginResourcePolicy { get; set; } = "same-origin";

    /// <summary>
    /// Gets or sets the <c>X-Permitted-Cross-Domain-Policies</c> header value, or <see langword="null"/> to omit.
    /// Defaults to <c>none</c>.
    /// </summary>
    public string? XPermittedCrossDomainPolicies { get; set; } = "none";

    /// <summary>
    /// Gets or sets the default <c>Cache-Control</c> header value applied when not already present, or <see langword="null"/> to omit.
    /// Defaults to <c>no-store, no-cache, must-revalidate</c>.
    /// </summary>
    public string? CacheControl { get; set; } = "no-store, no-cache, must-revalidate";

    /// <summary>
    /// Gets or sets a value indicating whether the <c>X-Powered-By</c> header is removed from responses.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool RemovePoweredByHeader { get; set; } = true;

    /// <summary>
    /// Gets or sets the strict <c>Content-Security-Policy</c> applied to API endpoints and non-Development environments.
    /// </summary>
    public string? ApiContentSecurityPolicy { get; set; } = "default-src 'none'; frame-ancestors 'none'";

    /// <summary>
    /// Gets or sets the relaxed <c>Content-Security-Policy</c> applied to matching development tool path prefixes in Development.
    /// </summary>
    public string? DevelopmentToolsContentSecurityPolicy { get; set; } =
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; frame-ancestors 'none'";

    /// <summary>
    /// Gets the path prefixes (matched by segment boundary in Development) that receive <see cref="DevelopmentToolsContentSecurityPolicy"/>.
    /// Defaults to <c>/swagger</c>, <c>/scalar</c>, <c>/api-docs</c>, and <c>/hangfire</c>.
    /// </summary>
    public IList<string> DevelopmentToolPathPrefixes { get; } =
    [
        "/swagger",
        "/scalar",
        "/api-docs",
        "/hangfire"
    ];

    /// <summary>
    /// Gets additional custom security headers to emit on responses.
    /// </summary>
    public IDictionary<string, string> CustomHeaders { get; } =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// HTTP Strict Transport Security (HSTS) configuration options.
/// </summary>
public sealed class ApiShieldHstsOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether HSTS is enabled.
    /// Defaults to <see langword="true"/> (applied outside Development by default).
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether HSTS is also applied in the Development environment.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool IncludeInDevelopment { get; set; }

    /// <summary>
    /// Gets or sets the HSTS <c>max-age</c> duration. Defaults to 365 days.
    /// </summary>
    public TimeSpan MaxAge { get; set; } = TimeSpan.FromDays(365);

    /// <summary>
    /// Gets or sets a value indicating whether <c>includeSubDomains</c> is emitted in the HSTS header.
    /// </summary>
    public bool IncludeSubDomains { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether <c>preload</c> is emitted in the HSTS header.
    /// Requires <see cref="IncludeSubDomains"/> to be <see langword="true"/> and <see cref="MaxAge"/> to be at least 365 days.
    /// </summary>
    public bool Preload { get; set; }

    /// <summary>
    /// Gets hosts excluded from receiving the HSTS header.
    /// </summary>
    public IList<string> ExcludedHosts { get; } = [];
}

/// <summary>
/// Standardized RFC 9110 <c>ProblemDetails</c> and validation error response options.
/// </summary>
public sealed class ApiShieldProblemDetailsOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether ProblemDetails enrichment and MVC validation formatting are enabled.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether <c>UseExceptionHandler()</c> is registered in <c>UseApiShieldPack()</c>.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool EnableExceptionHandler { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether <c>UseStatusCodePages()</c> is registered in <c>UseApiShieldPack()</c>.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool EnableStatusCodePages { get; set; } = true;

    /// <summary>
    /// Gets or sets the <c>type</c> URI emitted on validation <c>ProblemDetails</c> responses.
    /// Defaults to <see cref="ApiShieldPackDefaults.DefaultValidationProblemType"/>.
    /// </summary>
    public string ValidationProblemType { get; set; } = ApiShieldPackDefaults.DefaultValidationProblemType;

    /// <summary>
    /// Gets or sets the <c>title</c> emitted on MVC validation <c>ProblemDetails</c> responses.
    /// Defaults to <c>"Request validation failed."</c>.
    /// </summary>
    public string ValidationProblemTitle { get; set; } = "Request validation failed.";

    /// <summary>
    /// Gets or sets a value indicating whether <c>traceId</c> (preferring W3C <c>Activity.Current?.Id</c>) is added to <c>ProblemDetails.Extensions</c>.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool IncludeTraceId { get; set; } = true;

    /// <summary>
    /// Gets or sets the extension key used for trace identifiers. Defaults to <c>"traceId"</c>.
    /// </summary>
    public string TraceIdExtensionKey { get; set; } = "traceId";
}

/// <summary>
/// Reverse proxy forwarded headers configuration options.
/// </summary>
public sealed class ApiShieldForwardedHeadersOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether <c>UseForwardedHeaders()</c> is enabled.
    /// Defaults to <see langword="false"/>.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Gets or sets the forwarded headers to process.
    /// Defaults to <see cref="Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedFor"/> and <see cref="Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedProto"/>.
    /// </summary>
    public ForwardedHeaders ForwardedHeaders { get; set; } =
        ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;

    /// <summary>
    /// Gets or sets the maximum number of entries in the forwarded headers to process. Defaults to <c>1</c>.
    /// </summary>
    public int? ForwardLimit { get; set; } = 1;

    /// <summary>
    /// Gets or sets a value indicating whether all proxies and networks are trusted.
    /// Should only be <see langword="true"/> when network isolation guarantees only trusted ingress proxies can reach the application.
    /// </summary>
    public bool TrustAllProxies { get; set; }

    /// <summary>
    /// Gets the IP addresses of trusted proxies.
    /// </summary>
    public IList<string> KnownProxies { get; } = [];

    /// <summary>
    /// Gets the CIDR IP networks of trusted proxies (for example, <c>"10.0.0.0/8"</c>).
    /// </summary>
    public IList<string> KnownNetworks { get; } = [];
}
