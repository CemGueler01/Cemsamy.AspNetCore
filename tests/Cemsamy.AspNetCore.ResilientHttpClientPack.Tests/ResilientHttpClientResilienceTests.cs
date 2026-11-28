using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Polly;
using Polly.CircuitBreaker;
using Polly.RateLimiting;
using Polly.Timeout;
using Xunit;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack.Tests;

public sealed class ResilientHttpClientResilienceTests
{
    [Theory]
    [InlineData("GET")]
    [InlineData("HEAD")]
    [InlineData("OPTIONS")]
    [InlineData("TRACE")]
    public async Task SafeMethods_AreRetriedOnTransientFailures(string methodName)
    {
        int attempts = 0;
        var client = CreateClient(
            configureOptions: o =>
            {
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
                o.Retry.MaxDelay = TimeSpan.FromMilliseconds(10);
                o.Retry.UseJitter = false;
            },
            handler: _ =>
            {
                int current = Interlocked.Increment(ref attempts);
                return Task.FromResult(current < 3
                    ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                    : new HttpResponseMessage(HttpStatusCode.OK));
            });

        using var request = new HttpRequestMessage(new HttpMethod(methodName), "https://example.test/resource");
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(3, attempts);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task UnsafeMethods_ExecuteStrictlyOnceByDefault_OnTransientStatusCodes(string methodName)
    {
        int attempts = 0;
        var client = CreateClient(
            configureOptions: o =>
            {
                o.Retry.MaxRetryAttempts = 3;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
            },
            handler: _ =>
            {
                Interlocked.Increment(ref attempts);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            });

        using var request = new HttpRequestMessage(new HttpMethod(methodName), "https://example.test/mutations");
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(1, attempts);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task UnsafeMethods_ExecuteStrictlyOnce_WhenExceptionOccursAndOutcomeResultIsNull(string methodName)
    {
        int attempts = 0;
        var client = CreateClient(
            configureOptions: o =>
            {
                o.Retry.MaxRetryAttempts = 3;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
            },
            handler: _ =>
            {
                Interlocked.Increment(ref attempts);
                throw new HttpRequestException("Simulated connection reset");
            });

        using var request = new HttpRequestMessage(new HttpMethod(methodName), "https://example.test/charges");
        await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request));
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task PostWithNonEmptyIdempotencyKey_IsRetried_WhileMissingOrBlankHeaderIsNot()
    {
        int attempts = 0;
        var client = CreateClient(
            configureOptions: o =>
            {
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
                o.Retry.UseJitter = false;
                o.Retry.SafetyMode = RetrySafetyMode.SafeMethodsOrIdempotencyKey;
            },
            handler: _ =>
            {
                int current = Interlocked.Increment(ref attempts);
                return Task.FromResult(current == 1
                    ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                    : new HttpResponseMessage(HttpStatusCode.Created));
            });

        // 1. Blank Idempotency-Key -> NOT retried
        using var blankReq = new HttpRequestMessage(HttpMethod.Post, "https://example.test/orders");
        blankReq.Headers.TryAddWithoutValidation(ResilientHttpRequestOptions.DefaultIdempotencyKeyHeaderName, "   ");
        using var blankResp = await client.SendAsync(blankReq);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, blankResp.StatusCode);
        Assert.Equal(1, attempts);

        // 2. Non-empty Idempotency-Key -> retried
        attempts = 0;
        using var validReq = new HttpRequestMessage(HttpMethod.Post, "https://example.test/orders");
        validReq.Headers.Add(ResilientHttpRequestOptions.DefaultIdempotencyKeyHeaderName, "idem-123");
        using var validResp = await client.SendAsync(validReq);
        Assert.Equal(HttpStatusCode.Created, validResp.StatusCode);
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task PerRequestAllowRetryKey_OverridesMethodSafetyPolicy()
    {
        int attempts = 0;
        var client = CreateClient(
            configureOptions: o =>
            {
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
                o.Retry.UseJitter = false;
                o.Retry.SafetyMode = RetrySafetyMode.SafeMethodsOnly;
            },
            handler: _ =>
            {
                int current = Interlocked.Increment(ref attempts);
                return Task.FromResult(current == 1
                    ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                    : new HttpResponseMessage(HttpStatusCode.OK));
            });

        // Explicitly allow POST retry
        using var allowPost = new HttpRequestMessage(HttpMethod.Post, "https://example.test/idempotent-rpc");
        allowPost.Options.Set(ResilientHttpRequestOptions.AllowRetryKey, true);
        using var postResp = await client.SendAsync(allowPost);
        Assert.Equal(HttpStatusCode.OK, postResp.StatusCode);
        Assert.Equal(2, attempts);

        // Explicitly suppress GET retry
        attempts = 0;
        using var denyGet = new HttpRequestMessage(HttpMethod.Get, "https://example.test/no-retry");
        denyGet.Options.Set(ResilientHttpRequestOptions.AllowRetryKey, false);
        using var getResp = await client.SendAsync(denyGet);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, getResp.StatusCode);
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task SafeMethodsOnly_IgnoresIdempotencyKeyHeader_AndAllMethodsRetriesPost()
    {
        int attempts = 0;
        var safeOnlyClient = CreateClient(
            configureOptions: o =>
            {
                o.Retry.SafetyMode = RetrySafetyMode.SafeMethodsOnly;
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
            },
            handler: _ =>
            {
                Interlocked.Increment(ref attempts);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            });

        using var req1 = new HttpRequestMessage(HttpMethod.Post, "https://example.test/token");
        req1.Headers.Add(ResilientHttpRequestOptions.DefaultIdempotencyKeyHeaderName, "abc");
        using var resp1 = await safeOnlyClient.SendAsync(req1);
        Assert.Equal(1, attempts);

        attempts = 0;
        var allMethodsClient = CreateClient(
            configureOptions: o =>
            {
                o.Retry.SafetyMode = RetrySafetyMode.AllMethods;
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
            },
            handler: _ =>
            {
                Interlocked.Increment(ref attempts);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            });

        using var req2 = new HttpRequestMessage(HttpMethod.Post, "https://example.test/all");
        using var resp2 = await allMethodsClient.SendAsync(req2);
        Assert.Equal(3, attempts);
    }

    [Fact]
    public async Task MaxRetryAttemptsZero_ExecutesOnceWithoutValidationError()
    {
        int attempts = 0;
        var client = CreateClient(
            configureOptions: o => o.Retry.MaxRetryAttempts = 0,
            handler: _ =>
            {
                Interlocked.Increment(ref attempts);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            });

        using var resp = await client.GetAsync(new Uri("https://example.test/no-retry"));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        Assert.Equal(1, attempts);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.UnprocessableEntity)]
    public async Task NonTransient4xxResponses_AreNeverRetried(HttpStatusCode statusCode)
    {
        int attempts = 0;
        var client = CreateClient(
            configureOptions: o =>
            {
                o.Retry.MaxRetryAttempts = 3;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
            },
            handler: _ =>
            {
                Interlocked.Increment(ref attempts);
                return Task.FromResult(new HttpResponseMessage(statusCode));
            });

        using var resp = await client.GetAsync(new Uri("https://example.test/client-error"));
        Assert.Equal(statusCode, resp.StatusCode);
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task RetryAfterHeader_IsHonoredAndClampedToMaxRetryAfterDelay()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var recordedTimestamps = new List<DateTimeOffset>();

        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddHttpClient("RetryAfterClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(_ =>
            {
                recordedTimestamps.Add(fakeTime.GetUtcNow());
                if (recordedTimestamps.Count == 1)
                {
                    var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                    r.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(120));
                    return Task.FromResult(r);
                }

                if (recordedTimestamps.Count == 2)
                {
                    var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                    r.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(
                        fakeTime.GetUtcNow().AddSeconds(2));
                    return Task.FromResult(r);
                }

                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
            }))
            .AddToolkitResilience(o =>
            {
                o.Retry.MaxRetryAttempts = 3;
                o.Retry.MaxRetryAfterDelay = TimeSpan.FromSeconds(5);
                o.Retry.Delay = TimeSpan.FromSeconds(1);
                o.Retry.UseJitter = false;
            });

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("RetryAfterClient");

        var sendTask = client.GetAsync(new Uri("https://example.test/rate-limited"));

        // First call returns 429 with Retry-After: 120s -> clamped to 5s
        await WaitUntilAsync(() => recordedTimestamps.Count == 1);
        fakeTime.Advance(TimeSpan.FromSeconds(4));
        await Task.Yield();
        Assert.Single(recordedTimestamps);
        fakeTime.Advance(TimeSpan.FromSeconds(1));

        // Second call returns 429 with HTTP-Date +2s
        await WaitUntilAsync(() => recordedTimestamps.Count == 2);
        fakeTime.Advance(TimeSpan.FromSeconds(2));

        using var finalResponse = await sendTask;
        Assert.Equal(HttpStatusCode.OK, finalResponse.StatusCode);
        Assert.Equal(3, recordedTimestamps.Count);
        Assert.Equal(TimeSpan.FromSeconds(5), recordedTimestamps[1] - recordedTimestamps[0]);
        Assert.Equal(TimeSpan.FromSeconds(2), recordedTimestamps[2] - recordedTimestamps[1]);
    }

    [Fact]
    public async Task ExponentialBackoffWithJitter_RetriesAcrossExpectedBoundedDelays()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var attempts = 0;

        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddHttpClient("BackoffClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(_ =>
            {
                int current = Interlocked.Increment(ref attempts);
                return Task.FromResult(current < 4
                    ? new HttpResponseMessage(HttpStatusCode.BadGateway)
                    : new HttpResponseMessage(HttpStatusCode.OK));
            }))
            .AddToolkitResilience(o =>
            {
                o.Retry.MaxRetryAttempts = 3;
                o.Retry.BackoffType = DelayBackoffType.Exponential;
                o.Retry.UseJitter = true;
                o.Retry.Delay = TimeSpan.FromSeconds(1);
                o.Retry.MaxDelay = TimeSpan.FromSeconds(10);
            });

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("BackoffClient");

        var sendTask = client.GetAsync(new Uri("https://example.test/backoff"));
        for (int expectedAttempt = 1; expectedAttempt <= 3; expectedAttempt++)
        {
            int target = expectedAttempt;
            await WaitUntilAsync(() => attempts >= target);
            fakeTime.Advance(TimeSpan.FromSeconds(10));
        }

        using var response = await sendTask;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(4, attempts);
    }

    [Fact]
    public async Task CircuitBreaker_TransitionsClosedOpenHalfOpenClosed_WithFakeTimeProvider()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        bool failDownstream = true;
        int downstreamHits = 0;

        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddHttpClient("BreakerClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(_ =>
            {
                Interlocked.Increment(ref downstreamHits);
                return Task.FromResult(failDownstream
                    ? new HttpResponseMessage(HttpStatusCode.InternalServerError)
                    : new HttpResponseMessage(HttpStatusCode.OK));
            }))
            .AddToolkitResilience(o =>
            {
                o.Retry.MaxRetryAttempts = 0;
                o.CircuitBreaker.FailureRatio = 0.5;
                o.CircuitBreaker.MinimumThroughput = 2;
                o.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(30);
                o.CircuitBreaker.BreakDuration = TimeSpan.FromSeconds(15);
            });

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("BreakerClient");

        // 2 failures trip the circuit (Closed -> Open)
        using (var r1 = await client.GetAsync(new Uri("https://example.test/cb")))
        {
            Assert.Equal(HttpStatusCode.InternalServerError, r1.StatusCode);
        }

        using (var r2 = await client.GetAsync(new Uri("https://example.test/cb")))
        {
            Assert.Equal(HttpStatusCode.InternalServerError, r2.StatusCode);
        }

        Assert.Equal(2, downstreamHits);

        // While Open, request is rejected immediately without hitting downstream
        await Assert.ThrowsAsync<BrokenCircuitException>(() => client.GetAsync(new Uri("https://example.test/cb")));
        Assert.Equal(2, downstreamHits);

        // Advance past BreakDuration -> HalfOpen probe succeeds -> Closed
        fakeTime.Advance(TimeSpan.FromSeconds(16));
        failDownstream = false;

        using var probeResp = await client.GetAsync(new Uri("https://example.test/cb"));
        Assert.Equal(HttpStatusCode.OK, probeResp.StatusCode);
        Assert.Equal(3, downstreamHits);

        using var closedResp = await client.GetAsync(new Uri("https://example.test/cb"));
        Assert.Equal(HttpStatusCode.OK, closedResp.StatusCode);
        Assert.Equal(4, downstreamHits);
    }

    [Fact]
    public async Task AspireAndDuplicateHandlers_AreDeduplicatedByDefault_NoMultiplicativeStacking()
    {
        int attempts = 0;
        var services = new ServiceCollection();
        services.ConfigureHttpClientDefaults(b => b.AddStandardResilienceHandler(o =>
        {
            o.Retry.MaxRetryAttempts = 3;
            o.Retry.Delay = TimeSpan.FromMilliseconds(1);
        }));

        services.AddHttpClient("NoStackClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(_ =>
            {
                Interlocked.Increment(ref attempts);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }))
            .AddToolkitResilience(o =>
            {
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
                o.Retry.UseJitter = false;
            })
            .AddToolkitResilience(o =>
            {
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromMilliseconds(1);
                o.Retry.UseJitter = false;
            });

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("NoStackClient");
        using var resp = await client.GetAsync(new Uri("https://example.test/anti-stack"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        Assert.Equal(3, attempts); // Strictly 1 + 2 = 3, NOT (1+3)*(1+2)*(1+2) = 36
    }

    [Fact]
    public async Task CallerCancellation_StopsRetriesImmediately()
    {
        int attempts = 0;
        using var cts = new CancellationTokenSource();

        var client = CreateClient(
            configureOptions: o =>
            {
                o.Retry.MaxRetryAttempts = 3;
                o.Retry.Delay = TimeSpan.FromSeconds(5);
            },
            handler: ct =>
            {
                Interlocked.Increment(ref attempts);
                cts.Cancel();
                ct.ThrowIfCancellationRequested();
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.GetAsync(new Uri("https://example.test/cancel"), cts.Token));

        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task AttemptTimeout_And_TotalRequestTimeout_AreEnforcedIndependently()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        int attempts = 0;

        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddHttpClient("TimeoutClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(async ct =>
            {
                Interlocked.Increment(ref attempts);
                await Task.Delay(TimeSpan.FromSeconds(10), fakeTime, ct);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }))
            .AddToolkitResilience(o =>
            {
                o.Transport.ConnectTimeout = TimeSpan.FromSeconds(1);
                o.AttemptTimeout = TimeSpan.FromSeconds(2);
                o.TotalRequestTimeout = TimeSpan.FromSeconds(5);
                o.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(10);
                o.Retry.MaxRetryAttempts = 3;
                o.Retry.Delay = TimeSpan.FromSeconds(2);
                o.Retry.UseJitter = false;
            });

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("TimeoutClient");

        var sendTask = client.GetAsync(new Uri("https://example.test/slow"));
        await WaitUntilAsync(() => attempts == 1);
        fakeTime.Advance(TimeSpan.FromSeconds(2)); // t=2s: Attempt 1 times out -> Retry schedules 2s delay
        await Task.Delay(20);
        fakeTime.Advance(TimeSpan.FromSeconds(2)); // t=4s: Retry delay expires -> Attempt 2 starts
        await WaitUntilAsync(() => attempts == 2);
        fakeTime.Advance(TimeSpan.FromSeconds(1)); // t=5s: TotalRequestTimeout (5s) fires

        await Assert.ThrowsAsync<TimeoutRejectedException>(() => sendTask);
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task AttemptTimeout_CancelsSlowFirstAttempt_AndAllowsRetryToSucceed()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        int attempts = 0;

        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddHttpClient("AttemptTimeoutClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(async ct =>
            {
                int current = Interlocked.Increment(ref attempts);
                if (current == 1)
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), fakeTime, ct);
                }

                return new HttpResponseMessage(HttpStatusCode.OK);
            }))
            .AddToolkitResilience(o =>
            {
                o.Transport.ConnectTimeout = TimeSpan.FromSeconds(1);
                o.AttemptTimeout = TimeSpan.FromSeconds(2);
                o.TotalRequestTimeout = TimeSpan.FromSeconds(10);
                o.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(10);
                o.Retry.MaxRetryAttempts = 2;
                o.Retry.Delay = TimeSpan.FromSeconds(1);
                o.Retry.UseJitter = false;
            });

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("AttemptTimeoutClient");

        var sendTask = client.GetAsync(new Uri("https://example.test/slow-then-fast"));
        await WaitUntilAsync(() => attempts == 1);
        fakeTime.Advance(TimeSpan.FromSeconds(2)); // t=2s: Attempt 1 hits AttemptTimeout
        await Task.Delay(20);
        fakeTime.Advance(TimeSpan.FromSeconds(1)); // t=3s: Retry delay elapses -> Attempt 2 succeeds

        using var response = await sendTask;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task RateLimiter_WhenEnabled_EnforcesConcurrencyPermitLimit()
    {
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var services = new ServiceCollection();
        services.AddHttpClient("BulkheadClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(async _ =>
            {
                firstEntered.TrySetResult();
                await releaseFirst.Task;
                return new HttpResponseMessage(HttpStatusCode.OK);
            }))
            .AddToolkitResilience(o =>
            {
                o.RateLimiter.Enabled = true;
                o.RateLimiter.PermitLimit = 1;
                o.RateLimiter.QueueLimit = 0;
            });

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("BulkheadClient");

        var inFlight = client.GetAsync(new Uri("https://example.test/one"));
        await firstEntered.Task;

        await Assert.ThrowsAsync<RateLimiterRejectedException>(
            () => client.GetAsync(new Uri("https://example.test/two")));

        releaseFirst.SetResult();
        using var r1 = await inFlight;
        Assert.Equal(HttpStatusCode.OK, r1.StatusCode);
    }

    private static HttpClient CreateClient(
        Action<ResilientHttpClientOptions> configureOptions,
        Func<CancellationToken, Task<HttpResponseMessage>> handler)
    {
        var services = new ServiceCollection();
        services.AddHttpClient("TestClient")
            .ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(handler))
            .AddToolkitResilience(configureOptions);

        var sp = services.BuildServiceProvider();
        return sp.GetRequiredService<IHttpClientFactory>().CreateClient("TestClient");
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (int i = 0; i < 200; i++)
        {
            if (condition())
            {
                return;
            }

            await Task.Delay(5);
        }

        Assert.True(condition(), "Timed out waiting for async test condition.");
    }

    private sealed class DelegateHandler(Func<CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return handler(cancellationToken);
        }
    }
}
