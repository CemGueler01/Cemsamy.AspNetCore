using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Validates <see cref="ResilientHttpClientOptions"/> at startup and on configuration reload.
/// </summary>
public sealed class ResilientHttpClientOptionsValidator : IValidateOptions<ResilientHttpClientOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, ResilientHttpClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var errors = new List<string>();
        string prefix = string.IsNullOrWhiteSpace(name) ? "ResilientHttpClientOptions" : $"Clients:{name}";
        ValidateClientOptions(prefix, options, errors);

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }

    internal static void ValidateClientOptions(string prefix, ResilientHttpClientOptions? options, List<string> errors)
    {
        if (options is null)
        {
            errors.Add($"{prefix} must not be null.");
            return;
        }

        if (!Enum.IsDefined(options.Profile))
        {
            errors.Add($"{prefix}:Profile value '{options.Profile}' is not defined.");
        }

        if (options.BaseAddress is not null)
        {
            if (!options.BaseAddress.IsAbsoluteUri ||
                (!string.Equals(options.BaseAddress.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(options.BaseAddress.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            {
                errors.Add($"{prefix}:BaseAddress must be an absolute http or https URI.");
            }
        }

        if (options.AttemptTimeout <= TimeSpan.Zero)
        {
            errors.Add($"{prefix}:AttemptTimeout must be greater than TimeSpan.Zero.");
        }

        if (options.TotalRequestTimeout <= options.AttemptTimeout)
        {
            errors.Add($"{prefix}:TotalRequestTimeout ({options.TotalRequestTimeout}) must be strictly greater than AttemptTimeout ({options.AttemptTimeout}).");
        }

        ValidateRetry(prefix, options.Retry, errors);
        ValidateCircuitBreaker(prefix, options.AttemptTimeout, options.CircuitBreaker, errors);
        ValidateRateLimiter(prefix, options.RateLimiter, errors);
        ValidateTransport(prefix, options.AttemptTimeout, options.Transport, errors);

        for (int i = 0; i < options.AdditionalRedactedHeaders.Count; i++)
        {
            if (string.IsNullOrWhiteSpace(options.AdditionalRedactedHeaders[i]))
            {
                errors.Add($"{prefix}:AdditionalRedactedHeaders must not contain null or whitespace header names.");
                break;
            }
        }
    }

    private static void ValidateRetry(string prefix, ResilientHttpRetryOptions? retry, List<string> errors)
    {
        if (retry is null)
        {
            errors.Add($"{prefix}:Retry must not be null.");
            return;
        }

        if (retry.MaxRetryAttempts is < 0 or > 10)
        {
            errors.Add($"{prefix}:Retry:MaxRetryAttempts must be between 0 and 10.");
        }

        if (retry.Delay < TimeSpan.Zero)
        {
            errors.Add($"{prefix}:Retry:Delay must not be negative.");
        }

        if (retry.MaxDelay < retry.Delay)
        {
            errors.Add($"{prefix}:Retry:MaxDelay ({retry.MaxDelay}) must be greater than or equal to Retry:Delay ({retry.Delay}).");
        }

        if (retry.MaxRetryAfterDelay < TimeSpan.Zero)
        {
            errors.Add($"{prefix}:Retry:MaxRetryAfterDelay must not be negative.");
        }

        if (!Enum.IsDefined(retry.BackoffType))
        {
            errors.Add($"{prefix}:Retry:BackoffType value '{retry.BackoffType}' is not defined.");
        }

        if (!Enum.IsDefined(retry.SafetyMode))
        {
            errors.Add($"{prefix}:Retry:SafetyMode value '{retry.SafetyMode}' is not defined.");
        }

        if (retry.SafetyMode == RetrySafetyMode.SafeMethodsOrIdempotencyKey &&
            string.IsNullOrWhiteSpace(retry.IdempotencyKeyHeaderName))
        {
            errors.Add($"{prefix}:Retry:IdempotencyKeyHeaderName must not be null or whitespace when SafetyMode is SafeMethodsOrIdempotencyKey.");
        }
    }

    private static void ValidateCircuitBreaker(
        string prefix,
        TimeSpan attemptTimeout,
        ResilientHttpCircuitBreakerOptions? cb,
        List<string> errors)
    {
        if (cb is null)
        {
            errors.Add($"{prefix}:CircuitBreaker must not be null.");
            return;
        }

        if (double.IsNaN(cb.FailureRatio) || cb.FailureRatio <= 0.0 || cb.FailureRatio > 1.0)
        {
            errors.Add($"{prefix}:CircuitBreaker:FailureRatio must be in (0, 1].");
        }

        if (cb.MinimumThroughput < 2)
        {
            errors.Add($"{prefix}:CircuitBreaker:MinimumThroughput must be at least 2.");
        }

        if (cb.BreakDuration < TimeSpan.FromMilliseconds(500))
        {
            errors.Add($"{prefix}:CircuitBreaker:BreakDuration must be at least 500ms.");
        }

        if (attemptTimeout > TimeSpan.Zero)
        {
            if (attemptTimeout > TimeSpan.MaxValue / 2 || cb.SamplingDuration < attemptTimeout + attemptTimeout)
            {
                errors.Add($"{prefix}:CircuitBreaker:SamplingDuration ({cb.SamplingDuration}) must be at least 2 * AttemptTimeout ({attemptTimeout}).");
            }
        }
    }

    private static void ValidateRateLimiter(string prefix, ResilientHttpRateLimiterOptions? rateLimiter, List<string> errors)
    {
        if (rateLimiter is null)
        {
            errors.Add($"{prefix}:RateLimiter must not be null.");
            return;
        }

        if (rateLimiter.PermitLimit < 1)
        {
            errors.Add($"{prefix}:RateLimiter:PermitLimit must be at least 1.");
        }

        if (rateLimiter.QueueLimit < 0)
        {
            errors.Add($"{prefix}:RateLimiter:QueueLimit must be 0 or greater.");
        }
    }

    private static void ValidateTransport(
        string prefix,
        TimeSpan attemptTimeout,
        ResilientHttpTransportOptions? transport,
        List<string> errors)
    {
        if (transport is null)
        {
            errors.Add($"{prefix}:Transport must not be null.");
            return;
        }

        if (transport.ConnectTimeout <= TimeSpan.Zero)
        {
            errors.Add($"{prefix}:Transport:ConnectTimeout must be greater than TimeSpan.Zero.");
        }
        else if (attemptTimeout > TimeSpan.Zero && transport.ConnectTimeout > attemptTimeout)
        {
            errors.Add($"{prefix}:Transport:ConnectTimeout ({transport.ConnectTimeout}) must be less than or equal to AttemptTimeout ({attemptTimeout}).");
        }

        if (transport.PooledConnectionLifetime <= TimeSpan.Zero)
        {
            errors.Add($"{prefix}:Transport:PooledConnectionLifetime must be greater than TimeSpan.Zero.");
        }

        if (transport.PooledConnectionIdleTimeout < TimeSpan.Zero ||
            transport.PooledConnectionIdleTimeout > transport.PooledConnectionLifetime)
        {
            errors.Add($"{prefix}:Transport:PooledConnectionIdleTimeout ({transport.PooledConnectionIdleTimeout}) must be between TimeSpan.Zero and PooledConnectionLifetime ({transport.PooledConnectionLifetime}).");
        }

        if (transport.MaxAutomaticRedirections is < 1 or > 10)
        {
            errors.Add($"{prefix}:Transport:MaxAutomaticRedirections must be between 1 and 10.");
        }
    }
}

/// <summary>
/// Validates <see cref="ResilientHttpClientPackOptions"/> at startup and on configuration reload.
/// </summary>
public sealed class ResilientHttpClientPackOptionsValidator : IValidateOptions<ResilientHttpClientPackOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, ResilientHttpClientPackOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var errors = new List<string>();

        if (options.RegisterDefaultClients)
        {
            ResilientHttpClientOptionsValidator.ValidateClientOptions(ResilientHttpClientNames.ExternalAuth, options.ExternalAuth, errors);
            ResilientHttpClientOptionsValidator.ValidateClientOptions(ResilientHttpClientNames.ExternalApi, options.ExternalApi, errors);
        }

        foreach (var (clientName, clientOptions) in options.Clients)
        {
            if (string.IsNullOrWhiteSpace(clientName))
            {
                errors.Add("ResilientHttpClientPack:Clients must not contain null or whitespace client names.");
                continue;
            }

            if (options.RegisterDefaultClients &&
                (string.Equals(clientName, ResilientHttpClientNames.ExternalAuth, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(clientName, ResilientHttpClientNames.ExternalApi, StringComparison.OrdinalIgnoreCase)))
            {
                errors.Add($"ResilientHttpClientPack:Clients cannot redefine default client '{clientName}' when RegisterDefaultClients is enabled.");
                continue;
            }

            ResilientHttpClientOptionsValidator.ValidateClientOptions($"Clients:{clientName}", clientOptions, errors);
        }

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }
}
