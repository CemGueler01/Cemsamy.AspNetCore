using System.Buffers;
using System.Net;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Validates <see cref="ApiShieldPackOptions"/> at application startup to fail fast on insecure or invalid configurations.
/// </summary>
public sealed class ApiShieldPackOptionsValidator : IValidateOptions<ApiShieldPackOptions>
{
    private static readonly SearchValues<char> ControlChars = SearchValues.Create("\r\n\0");

    private static readonly string[] AllowedCorpValues =
    [
        "same-origin",
        "same-site",
        "cross-origin"
    ];

    private static readonly string[] AllowedCoopValues =
    [
        "unsafe-none",
        "same-origin-allow-popups",
        "same-origin",
        "noopener-allow-popups"
    ];

    private static readonly string[] AllowedCoepValues =
    [
        "unsafe-none",
        "require-corp",
        "credentialless"
    ];

    private readonly IHostEnvironment? _environment;

    /// <summary>
    /// Initializes a new instance of the <see cref="ApiShieldPackOptionsValidator"/> class.
    /// </summary>
    /// <param name="environment">The optional hosting environment.</param>
    public ApiShieldPackOptionsValidator(IHostEnvironment? environment = null)
    {
        _environment = environment;
    }

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, ApiShieldPackOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var failures = new List<string>();
        var isDevelopment = _environment?.IsDevelopment() ?? false;

        ValidateCompression(options.Compression, failures);
        ValidateCors(options.Cors, isDevelopment, failures);
        ValidateSecurityHeaders(options.SecurityHeaders, failures);
        ValidateHsts(options.Hsts, failures);
        ValidateProblemDetails(options.ProblemDetails, failures);
        ValidateForwardedHeaders(options.ForwardedHeaders, failures);

        return failures.Count > 0
            ? ValidateOptionsResult.Fail(failures)
            : ValidateOptionsResult.Success;
    }

    private static void ValidateCompression(ApiShieldCompressionOptions compression, List<string> failures)
    {
        if (!compression.Enabled)
        {
            return;
        }

        foreach (var mimeType in compression.AdditionalMimeTypes)
        {
            if (string.IsNullOrWhiteSpace(mimeType) ||
                ContainsControlChars(mimeType) ||
                !mimeType.Contains('/', StringComparison.Ordinal))
            {
                failures.Add($"ApiShield:Compression:AdditionalMimeTypes entry '{mimeType}' is not a valid MIME type.");
            }
        }
    }

    private static void ValidateCors(ApiShieldCorsOptions cors, bool isDevelopment, List<string> failures)
    {
        if (!cors.Enabled)
        {
            return;
        }

        if (!isDevelopment && cors.AllowedOrigins.Count == 0)
        {
            failures.Add("ApiShield:Cors:AllowedOrigins must contain at least one origin outside Development.");
        }

        var hasWildcard = cors.AllowedOrigins.Any(static origin => string.Equals(origin, "*", StringComparison.Ordinal));
        if (hasWildcard && cors.AllowCredentials)
        {
            failures.Add("ApiShield:Cors:AllowedOrigins cannot contain '*' when AllowCredentials is true.");
        }

        if (hasWildcard && cors.AllowedOrigins.Count > 1)
        {
            failures.Add("ApiShield:Cors:AllowedOrigins cannot mix '*' with explicit origins.");
        }

        if (isDevelopment && cors.AllowedOrigins.Count == 0 && cors.AllowCredentials)
        {
            failures.Add("ApiShield:Cors:AllowCredentials cannot be true when AllowedOrigins is empty.");
        }

        foreach (var origin in cors.AllowedOrigins)
        {
            if (string.Equals(origin, "*", StringComparison.Ordinal))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(origin) || ContainsControlChars(origin))
            {
                failures.Add($"ApiShield:Cors:AllowedOrigins entry '{origin}' is invalid.");
                continue;
            }

            if (origin.EndsWith('/'))
            {
                failures.Add($"ApiShield:Cors:AllowedOrigins entry '{origin}' must not end with a trailing slash.");
                continue;
            }

            if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                failures.Add($"ApiShield:Cors:AllowedOrigins entry '{origin}' must be an absolute HTTP or HTTPS origin.");
                continue;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo) ||
                !string.IsNullOrEmpty(uri.Query) ||
                !string.IsNullOrEmpty(uri.Fragment) ||
                uri.AbsolutePath != "/")
            {
                failures.Add($"ApiShield:Cors:AllowedOrigins entry '{origin}' must specify scheme, host, and optional port only.");
                continue;
            }

            if (!isDevelopment &&
                cors.AllowCredentials &&
                !cors.AllowNonHttpsOriginsWithCredentials &&
                uri.Scheme != Uri.UriSchemeHttps)
            {
                failures.Add(
                    $"ApiShield:Cors:AllowedOrigins entry '{origin}' must use HTTPS when AllowCredentials is true outside Development unless AllowNonHttpsOriginsWithCredentials is true.");
            }
        }

        ValidateTokenList(cors.AllowedMethods, "ApiShield:Cors:AllowedMethods", failures);
        ValidateTokenList(cors.AllowedHeaders, "ApiShield:Cors:AllowedHeaders", failures);
        ValidateTokenList(cors.ExposedHeaders, "ApiShield:Cors:ExposedHeaders", failures);

        if (cors.PreflightMaxAge is { } maxAge && maxAge < TimeSpan.Zero)
        {
            failures.Add("ApiShield:Cors:PreflightMaxAge cannot be negative.");
        }
    }

    private static void ValidateSecurityHeaders(ApiShieldSecurityHeadersOptions headers, List<string> failures)
    {
        if (!headers.Enabled)
        {
            return;
        }

        CheckHeaderValue(headers.XContentTypeOptions, "ApiShield:SecurityHeaders:XContentTypeOptions", failures);
        CheckHeaderValue(headers.XFrameOptions, "ApiShield:SecurityHeaders:XFrameOptions", failures);
        CheckHeaderValue(headers.XXssProtection, "ApiShield:SecurityHeaders:XXssProtection", failures);
        CheckHeaderValue(headers.ReferrerPolicy, "ApiShield:SecurityHeaders:ReferrerPolicy", failures);
        CheckHeaderValue(headers.PermissionsPolicy, "ApiShield:SecurityHeaders:PermissionsPolicy", failures);
        CheckHeaderValue(headers.CrossOriginOpenerPolicy, "ApiShield:SecurityHeaders:CrossOriginOpenerPolicy", failures);
        CheckHeaderValue(headers.CrossOriginEmbedderPolicy, "ApiShield:SecurityHeaders:CrossOriginEmbedderPolicy", failures);
        CheckHeaderValue(headers.CrossOriginResourcePolicy, "ApiShield:SecurityHeaders:CrossOriginResourcePolicy", failures);
        CheckHeaderValue(headers.XPermittedCrossDomainPolicies, "ApiShield:SecurityHeaders:XPermittedCrossDomainPolicies", failures);
        CheckHeaderValue(headers.CacheControl, "ApiShield:SecurityHeaders:CacheControl", failures);
        CheckHeaderValue(headers.ApiContentSecurityPolicy, "ApiShield:SecurityHeaders:ApiContentSecurityPolicy", failures);
        CheckHeaderValue(headers.DevelopmentToolsContentSecurityPolicy, "ApiShield:SecurityHeaders:DevelopmentToolsContentSecurityPolicy", failures);

        if (headers.XXssProtection is not null &&
            headers.XXssProtection.Length > 0 &&
            !string.Equals(headers.XXssProtection, "0", StringComparison.Ordinal))
        {
            failures.Add("ApiShield:SecurityHeaders:XXssProtection must be null, empty, or \"0\".");
        }

        ValidateAllowlistedHeader(
            headers.CrossOriginResourcePolicy,
            AllowedCorpValues,
            "ApiShield:SecurityHeaders:CrossOriginResourcePolicy",
            failures);

        ValidateAllowlistedHeader(
            headers.CrossOriginOpenerPolicy,
            AllowedCoopValues,
            "ApiShield:SecurityHeaders:CrossOriginOpenerPolicy",
            failures);

        ValidateAllowlistedHeader(
            headers.CrossOriginEmbedderPolicy,
            AllowedCoepValues,
            "ApiShield:SecurityHeaders:CrossOriginEmbedderPolicy",
            failures);

        foreach (var prefix in headers.DevelopmentToolPathPrefixes)
        {
            if (string.IsNullOrWhiteSpace(prefix) || ContainsControlChars(prefix) || !prefix.StartsWith('/'))
            {
                failures.Add(
                    $"ApiShield:SecurityHeaders:DevelopmentToolPathPrefixes entry '{prefix}' must start with '/' and contain no control characters.");
            }
        }

        foreach (var kvp in headers.CustomHeaders)
        {
            if (string.IsNullOrWhiteSpace(kvp.Key) || ContainsControlChars(kvp.Key))
            {
                failures.Add($"ApiShield:SecurityHeaders:CustomHeaders key '{kvp.Key}' is invalid.");
            }

            if (kvp.Value is null || ContainsControlChars(kvp.Value))
            {
                failures.Add($"ApiShield:SecurityHeaders:CustomHeaders value for '{kvp.Key}' contains invalid characters.");
            }
        }
    }

    private static void ValidateHsts(ApiShieldHstsOptions hsts, List<string> failures)
    {
        if (!hsts.Enabled)
        {
            return;
        }

        if (hsts.MaxAge <= TimeSpan.Zero)
        {
            failures.Add("ApiShield:Hsts:MaxAge must be greater than zero.");
        }

        if (hsts.Preload)
        {
            if (!hsts.IncludeSubDomains)
            {
                failures.Add("ApiShield:Hsts:IncludeSubDomains must be true when Preload is true.");
            }

            if (hsts.MaxAge < TimeSpan.FromDays(365))
            {
                failures.Add("ApiShield:Hsts:MaxAge must be at least 365 days when Preload is true.");
            }
        }

        ValidateTokenList(hsts.ExcludedHosts, "ApiShield:Hsts:ExcludedHosts", failures);
    }

    private static void ValidateProblemDetails(ApiShieldProblemDetailsOptions problemDetails, List<string> failures)
    {
        if (!problemDetails.Enabled)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(problemDetails.ValidationProblemType))
        {
            failures.Add("ApiShield:ProblemDetails:ValidationProblemType cannot be empty.");
        }

        if (string.IsNullOrWhiteSpace(problemDetails.ValidationProblemTitle))
        {
            failures.Add("ApiShield:ProblemDetails:ValidationProblemTitle cannot be empty.");
        }

        if (problemDetails.IncludeTraceId && string.IsNullOrWhiteSpace(problemDetails.TraceIdExtensionKey))
        {
            failures.Add("ApiShield:ProblemDetails:TraceIdExtensionKey cannot be empty when IncludeTraceId is true.");
        }
    }

    private static void ValidateForwardedHeaders(ApiShieldForwardedHeadersOptions forwarded, List<string> failures)
    {
        if (!forwarded.Enabled)
        {
            return;
        }

        if (!forwarded.TrustAllProxies &&
            forwarded.KnownProxies.Count == 0 &&
            forwarded.KnownNetworks.Count == 0)
        {
            failures.Add(
                "ApiShield:ForwardedHeaders requires at least one entry in KnownProxies or KnownNetworks when Enabled is true, unless TrustAllProxies is true.");
        }

        foreach (var proxy in forwarded.KnownProxies)
        {
            if (string.IsNullOrWhiteSpace(proxy) || !IPAddress.TryParse(proxy, out _))
            {
                failures.Add($"ApiShield:ForwardedHeaders:KnownProxies entry '{proxy}' is not a valid IP address.");
            }
        }

        foreach (var network in forwarded.KnownNetworks)
        {
            if (string.IsNullOrWhiteSpace(network) || !IPNetwork.TryParse(network, out _))
            {
                failures.Add($"ApiShield:ForwardedHeaders:KnownNetworks entry '{network}' is not a valid CIDR IP network.");
            }
        }

        if (forwarded.ForwardLimit is { } limit && limit < 1)
        {
            failures.Add("ApiShield:ForwardedHeaders:ForwardLimit must be at least 1.");
        }
    }

    private static void ValidateAllowlistedHeader(
        string? value,
        string[] allowedValues,
        string optionPath,
        List<string> failures)
    {
        if (value is null)
        {
            return;
        }

        if (!allowedValues.Contains(value, StringComparer.Ordinal))
        {
            failures.Add($"{optionPath} value '{value}' is invalid. Allowed values: {string.Join(", ", allowedValues)}.");
        }
    }

    private static void ValidateTokenList(IList<string> values, string optionPath, List<string> failures)
    {
        foreach (var item in values)
        {
            if (string.IsNullOrWhiteSpace(item) || ContainsControlChars(item))
            {
                failures.Add($"{optionPath} contains an invalid entry.");
            }
        }
    }

    private static void CheckHeaderValue(string? value, string optionPath, List<string> failures)
    {
        if (value is not null && ContainsControlChars(value))
        {
            failures.Add($"{optionPath} contains forbidden control characters (CR, LF, or NUL).");
        }
    }

    private static bool ContainsControlChars(string value)
    {
        return value.AsSpan().IndexOfAny(ControlChars) >= 0;
    }
}
