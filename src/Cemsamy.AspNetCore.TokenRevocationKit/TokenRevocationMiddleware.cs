using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Post-authentication middleware that rejects requests bearing revoked JWTs (by <c>jti</c> claim or bearer token).
/// Unauthenticated requests are short-circuited immediately without touching the revocation store.
/// </summary>
public sealed partial class TokenRevocationMiddleware
{
    private const string JtiClaimType = "jti";
    private const string BearerPrefix = "Bearer ";

    private readonly RequestDelegate _next;
    private readonly ITokenBlacklistService _blacklistService;
    private readonly ILogger<TokenRevocationMiddleware>? _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenRevocationMiddleware"/> class.
    /// </summary>
    /// <param name="next">The next middleware in the pipeline.</param>
    /// <param name="blacklistService">The token blacklist service.</param>
    /// <param name="logger">An optional logger instance.</param>
    public TokenRevocationMiddleware(
        RequestDelegate next,
        ITokenBlacklistService blacklistService,
        ILogger<TokenRevocationMiddleware>? logger = null)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _blacklistService = blacklistService ?? throw new ArgumentNullException(nameof(blacklistService));
        _logger = logger;
    }

    /// <summary>
    /// Evaluates authenticated requests against the token revocation blacklist.
    /// </summary>
    /// <param name="context">The HTTP context.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.User.Identity?.IsAuthenticated != true)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var jti = context.User.FindFirst(JtiClaimType)?.Value;
        var bearerToken = ExtractBearerToken(context);

        if (string.IsNullOrWhiteSpace(bearerToken) &&
            string.IsNullOrWhiteSpace(jti) &&
            context.RequestServices.GetService<IAuthenticationService>() is not null)
        {
            bearerToken = await context.GetTokenAsync("access_token").ConfigureAwait(false);
        }

        bool isRevoked;
        try
        {
            isRevoked = false;

            if (!string.IsNullOrWhiteSpace(jti))
            {
                isRevoked = await _blacklistService.IsBlacklistedAsync(jti, context.RequestAborted)
                    .ConfigureAwait(false);
            }

            if (!isRevoked &&
                !string.IsNullOrWhiteSpace(bearerToken) &&
                !string.Equals(bearerToken, jti, StringComparison.Ordinal))
            {
                isRevoked = await _blacklistService.IsBlacklistedAsync(bearerToken, context.RequestAborted)
                    .ConfigureAwait(false);
            }
        }
        catch (TokenRevocationStoreException ex)
        {
            if (_logger is not null)
            {
                LogStoreUnavailable(_logger, ex);
            }

            if (!context.Response.HasStarted)
            {
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                context.Response.Headers.CacheControl = "no-store";
            }

            return;
        }

        if (isRevoked)
        {
            if (_logger is not null)
            {
                LogRevokedTokenRejected(_logger);
            }

            if (!context.Response.HasStarted)
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                context.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
                context.Response.Headers.CacheControl = "no-store";
            }

            return;
        }

        await _next(context).ConfigureAwait(false);
    }

    private static string? ExtractBearerToken(HttpContext context)
    {
        var authHeaders = context.Request.Headers.Authorization;
        for (var i = 0; i < authHeaders.Count; i++)
        {
            var header = authHeaders[i];
            if (string.IsNullOrWhiteSpace(header))
            {
                continue;
            }

            if (header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
            {
                var candidate = header[BearerPrefix.Length..].Trim();
                if (!string.IsNullOrEmpty(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    [LoggerMessage(
        EventId = 3401,
        Level = LogLevel.Information,
        Message = "Rejected authenticated request because the presented token has been revoked.")]
    private static partial void LogRevokedTokenRejected(ILogger logger);

    [LoggerMessage(
        EventId = 3402,
        Level = LogLevel.Error,
        Message = "Token revocation store is unavailable; returning 503 Service Unavailable.")]
    private static partial void LogStoreUnavailable(ILogger logger, Exception exception);
}
