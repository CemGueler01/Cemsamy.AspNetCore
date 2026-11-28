using System.Threading.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Options;
using Polly;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

/// <summary>
/// Builder extensions for applying hardened resilience, transport, and logging policies to <see cref="IHttpClientBuilder"/>.
/// </summary>
public static class ResilientHttpClientBuilderExtensions
{
    private static long s_pipelineSequence;

    private static readonly HashSet<string> DefaultRedactedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "Set-Cookie",
        "X-Api-Key",
        "X-Auth-Token"
    };

    /// <summary>
    /// Applies the toolkit's hardened resilience pipeline, transport settings, and sensitive header redaction
    /// using the <see cref="ResilientHttpClientProfile.Standard"/> profile as a baseline.
    /// </summary>
    /// <param name="builder">The HTTP client builder.</param>
    /// <param name="configure">An optional delegate to customize <see cref="ResilientHttpClientOptions"/>.</param>
    /// <returns>The updated <see cref="IHttpClientBuilder"/>.</returns>
    public static IHttpClientBuilder AddToolkitResilience(
        this IHttpClientBuilder builder,
        Action<ResilientHttpClientOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        return AddToolkitResilienceCore(builder, profile: null, configure);
    }

    /// <summary>
    /// Applies the toolkit's hardened resilience pipeline, transport settings, and sensitive header redaction
    /// seeded from the specified <paramref name="profile"/>.
    /// </summary>
    /// <param name="builder">The HTTP client builder.</param>
    /// <param name="profile">The resilience profile preset to apply.</param>
    /// <param name="configure">An optional delegate to customize <see cref="ResilientHttpClientOptions"/>.</param>
    /// <returns>The updated <see cref="IHttpClientBuilder"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="profile"/> is not a defined <see cref="ResilientHttpClientProfile"/> value.</exception>
    public static IHttpClientBuilder AddToolkitResilience(
        this IHttpClientBuilder builder,
        ResilientHttpClientProfile profile,
        Action<ResilientHttpClientOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);

        if (!Enum.IsDefined(profile))
        {
            throw new ArgumentOutOfRangeException(nameof(profile), profile, "Unsupported resilience client profile.");
        }

        return AddToolkitResilienceCore(builder, profile, configure);
    }

    /// <summary>
    /// Applies the toolkit's hardened resilience pipeline using the <see cref="ResilientHttpClientProfile.Standard"/> profile.
    /// </summary>
    /// <param name="builder">The HTTP client builder.</param>
    /// <returns>The updated <see cref="IHttpClientBuilder"/>.</returns>
    public static IHttpClientBuilder AddToolkitStandardResilience(this IHttpClientBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        return AddToolkitResilienceCore(builder, ResilientHttpClientProfile.Standard, configure: null);
    }

    /// <summary>
    /// Applies the toolkit's hardened resilience pipeline using the <see cref="ResilientHttpClientProfile.Standard"/> profile
    /// with optional customization.
    /// </summary>
    /// <param name="builder">The HTTP client builder.</param>
    /// <param name="configure">An optional delegate to customize <see cref="ResilientHttpClientOptions"/>.</param>
    /// <returns>The updated <see cref="IHttpClientBuilder"/>.</returns>
    public static IHttpClientBuilder AddToolkitStandardResilience(
        this IHttpClientBuilder builder,
        Action<ResilientHttpClientOptions>? configure)
    {
        ArgumentNullException.ThrowIfNull(builder);

        return AddToolkitResilienceCore(builder, ResilientHttpClientProfile.Standard, configure);
    }

    private static IHttpClientBuilder AddToolkitResilienceCore(
        IHttpClientBuilder builder,
        ResilientHttpClientProfile? profile,
        Action<ResilientHttpClientOptions>? configure)
    {
        string clientName = builder.Name;

        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<ResilientHttpClientOptions>, ResilientHttpClientOptionsValidator>());

        var optionsBuilder = builder.Services.AddOptions<ResilientHttpClientOptions>(clientName);
        if (profile.HasValue)
        {
            var selectedProfile = profile.Value;
            optionsBuilder.Configure(options =>
                options.CopyFrom(ResilientHttpClientOptions.CreatePreset(selectedProfile)));
        }

        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }

        optionsBuilder.ValidateOnStart();

        builder.SetHandlerLifetime(Timeout.InfiniteTimeSpan);

        builder.ConfigureHttpClient((serviceProvider, client) =>
        {
            client.Timeout = Timeout.InfiniteTimeSpan;

            var options = serviceProvider
                .GetRequiredService<IOptionsMonitor<ResilientHttpClientOptions>>()
                .Get(clientName);

            if (options.BaseAddress is not null)
            {
                client.BaseAddress = options.BaseAddress;
            }
        });

        builder.ConfigurePrimaryHttpMessageHandler((handler, serviceProvider) =>
        {
            if (handler is SocketsHttpHandler socketsHandler)
            {
                var transport = serviceProvider
                    .GetRequiredService<IOptionsMonitor<ResilientHttpClientOptions>>()
                    .Get(clientName)
                    .Transport;

                socketsHandler.ConnectTimeout = transport.ConnectTimeout;
                socketsHandler.PooledConnectionLifetime = transport.PooledConnectionLifetime;
                socketsHandler.PooledConnectionIdleTimeout = transport.PooledConnectionIdleTimeout;
                socketsHandler.UseCookies = transport.UseCookies;
                socketsHandler.AllowAutoRedirect = transport.AllowAutoRedirect;
                socketsHandler.MaxAutomaticRedirections = transport.MaxAutomaticRedirections;
                socketsHandler.AutomaticDecompression = transport.AutomaticDecompression;
            }
        });

        builder.Services.AddOptions<HttpClientFactoryOptions>(clientName)
            .PostConfigure<IOptionsMonitor<ResilientHttpClientOptions>>((factoryOptions, monitor) =>
            {
                var previousPredicate = factoryOptions.ShouldRedactHeaderValue;
                factoryOptions.ShouldRedactHeaderValue = headerName =>
                {
                    if (previousPredicate is not null && previousPredicate(headerName))
                    {
                        return true;
                    }

                    if (DefaultRedactedHeaders.Contains(headerName))
                    {
                        return true;
                    }

                    var additionalHeaders = monitor.Get(clientName).AdditionalRedactedHeaders;
                    for (int i = 0; i < additionalHeaders.Count; i++)
                    {
                        if (string.Equals(additionalHeaders[i], headerName, StringComparison.OrdinalIgnoreCase))
                        {
                            return true;
                        }
                    }

                    return false;
                };
            });

        builder.ConfigureAdditionalHttpMessageHandlers((handlers, serviceProvider) =>
        {
            var options = serviceProvider
                .GetRequiredService<IOptionsMonitor<ResilientHttpClientOptions>>()
                .Get(clientName);

            if (!options.ReplaceExistingResilienceHandlers)
            {
                return;
            }

            for (int i = handlers.Count - 1; i >= 0; i--)
            {
                if (handlers[i] is ResilienceHandler)
                {
                    handlers.RemoveAt(i);
                }
            }
        });

        string pipelineName = $"Cemsamy.ResilientHttpClientPack.{Interlocked.Increment(ref s_pipelineSequence)}";
        builder.AddResilienceHandler(pipelineName, (pipelineBuilder, context) =>
        {
            context.EnableReloads<ResilientHttpClientOptions>(clientName);

            var options = context.GetOptions<ResilientHttpClientOptions>(clientName);
            var timeProvider = context.ServiceProvider.GetService<TimeProvider>()
                ?? pipelineBuilder.TimeProvider
                ?? TimeProvider.System;

            if (options.RateLimiter.Enabled)
            {
                pipelineBuilder.AddRateLimiter(new HttpRateLimiterStrategyOptions
                {
                    Name = "RateLimiter",
                    DefaultRateLimiterOptions = new ConcurrencyLimiterOptions
                    {
                        PermitLimit = options.RateLimiter.PermitLimit,
                        QueueLimit = options.RateLimiter.QueueLimit
                    }
                });
            }

            pipelineBuilder.AddTimeout(new HttpTimeoutStrategyOptions
            {
                Name = "TotalRequestTimeout",
                Timeout = options.TotalRequestTimeout
            });

            if (options.Retry.MaxRetryAttempts > 0)
            {
                var retryOptions = new HttpRetryStrategyOptions
                {
                    Name = "Retry",
                    MaxRetryAttempts = options.Retry.MaxRetryAttempts,
                    Delay = options.Retry.Delay,
                    BackoffType = options.Retry.BackoffType,
                    UseJitter = options.Retry.UseJitter,
                    MaxDelay = options.Retry.MaxDelay,
                    ShouldRetryAfterHeader = options.Retry.ShouldRetryAfterHeader
                };

                var defaultShouldHandle = retryOptions.ShouldHandle;
                var retrySettings = options.Retry;

                retryOptions.ShouldHandle = async args =>
                {
                    if (!await defaultShouldHandle(args).ConfigureAwait(false))
                    {
                        return false;
                    }

                    var request = args.Context.GetRequestMessage();
                    return ShouldRetryRequest(request, retrySettings);
                };

                retryOptions.DelayGenerator = options.Retry.ShouldRetryAfterHeader
                    ? args => GenerateRetryAfterDelay(args.Outcome.Result, timeProvider, retrySettings.MaxRetryAfterDelay)
                    : null;

                pipelineBuilder.AddRetry(retryOptions);
            }

            pipelineBuilder.AddCircuitBreaker(new HttpCircuitBreakerStrategyOptions
            {
                Name = "CircuitBreaker",
                FailureRatio = options.CircuitBreaker.FailureRatio,
                MinimumThroughput = options.CircuitBreaker.MinimumThroughput,
                SamplingDuration = options.CircuitBreaker.SamplingDuration,
                BreakDuration = options.CircuitBreaker.BreakDuration
            });

            pipelineBuilder.AddTimeout(new HttpTimeoutStrategyOptions
            {
                Name = "AttemptTimeout",
                Timeout = options.AttemptTimeout
            });
        });

        return builder;
    }

    private static bool ShouldRetryRequest(HttpRequestMessage? request, ResilientHttpRetryOptions retryOptions)
    {
        if (request is null)
        {
            return false;
        }

        if (request.Options.TryGetValue(ResilientHttpRequestOptions.AllowRetryKey, out bool allowRetry))
        {
            return allowRetry;
        }

        switch (retryOptions.SafetyMode)
        {
            case RetrySafetyMode.AllMethods:
                return true;

            case RetrySafetyMode.SafeMethodsOnly:
                return IsSafeHttpMethod(request.Method);

            case RetrySafetyMode.SafeMethodsOrIdempotencyKey:
                if (IsSafeHttpMethod(request.Method))
                {
                    return true;
                }

                if (string.IsNullOrWhiteSpace(retryOptions.IdempotencyKeyHeaderName))
                {
                    return false;
                }

                if (!request.Headers.TryGetValues(retryOptions.IdempotencyKeyHeaderName, out var values))
                {
                    return false;
                }

                foreach (string value in values)
                {
                    if (!string.IsNullOrWhiteSpace(value))
                    {
                        return true;
                    }
                }

                return false;

            default:
                return false;
        }
    }

    private static bool IsSafeHttpMethod(HttpMethod method)
    {
        return method == HttpMethod.Get ||
               method == HttpMethod.Head ||
               method == HttpMethod.Options ||
               method == HttpMethod.Trace;
    }

    private static ValueTask<TimeSpan?> GenerateRetryAfterDelay(
        HttpResponseMessage? response,
        TimeProvider timeProvider,
        TimeSpan maxRetryAfterDelay)
    {
        if (response?.Headers.RetryAfter is not { } retryAfter)
        {
            return new ValueTask<TimeSpan?>((TimeSpan?)null);
        }

        TimeSpan? parsedDelay = null;
        if (retryAfter.Delta is { } delta)
        {
            parsedDelay = delta;
        }
        else if (retryAfter.Date is { } date)
        {
            parsedDelay = date - timeProvider.GetUtcNow();
        }

        if (parsedDelay is not { } rawDelay)
        {
            return new ValueTask<TimeSpan?>((TimeSpan?)null);
        }

        if (rawDelay < TimeSpan.Zero)
        {
            rawDelay = TimeSpan.Zero;
        }

        if (rawDelay > maxRetryAfterDelay)
        {
            rawDelay = maxRetryAfterDelay;
        }

        return new ValueTask<TimeSpan?>(rawDelay);
    }
}
