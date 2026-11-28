using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Polly;
using Xunit;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack.Tests;

public sealed class ResilientHttpClientOptionsTests
{
    [Fact]
    public void CreatePreset_Standard_MatchesContractDefaults()
    {
        var opts = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.Standard);

        Assert.Equal(ResilientHttpClientProfile.Standard, opts.Profile);
        Assert.Equal(TimeSpan.FromSeconds(30), opts.TotalRequestTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), opts.AttemptTimeout);
        Assert.Equal(3, opts.Retry.MaxRetryAttempts);
        Assert.Equal(TimeSpan.FromSeconds(1), opts.Retry.Delay);
        Assert.Equal(DelayBackoffType.Exponential, opts.Retry.BackoffType);
        Assert.True(opts.Retry.UseJitter);
        Assert.Equal(TimeSpan.FromSeconds(10), opts.Retry.MaxDelay);
        Assert.Equal(TimeSpan.FromSeconds(10), opts.Retry.MaxRetryAfterDelay);
        Assert.Equal(RetrySafetyMode.SafeMethodsOrIdempotencyKey, opts.Retry.SafetyMode);
        Assert.Equal(0.10, opts.CircuitBreaker.FailureRatio);
        Assert.Equal(30, opts.CircuitBreaker.MinimumThroughput);
        Assert.Equal(TimeSpan.FromSeconds(30), opts.CircuitBreaker.SamplingDuration);
        Assert.Equal(TimeSpan.FromSeconds(15), opts.CircuitBreaker.BreakDuration);
        Assert.Equal(TimeSpan.FromSeconds(5), opts.Transport.ConnectTimeout);
        Assert.Equal(TimeSpan.FromMinutes(5), opts.Transport.PooledConnectionLifetime);
        Assert.Equal(TimeSpan.FromMinutes(1), opts.Transport.PooledConnectionIdleTimeout);
        Assert.False(opts.Transport.UseCookies);
        Assert.False(opts.Transport.AllowAutoRedirect);
        Assert.Equal(
            DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            opts.Transport.AutomaticDecompression);
        Assert.True(opts.ReplaceExistingResilienceHandlers);
    }

    [Fact]
    public void CreatePreset_FastFail_MatchesContractDefaults()
    {
        var opts = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.FastFail);

        Assert.Equal(ResilientHttpClientProfile.FastFail, opts.Profile);
        Assert.Equal(TimeSpan.FromSeconds(10), opts.TotalRequestTimeout);
        Assert.Equal(TimeSpan.FromSeconds(3), opts.AttemptTimeout);
        Assert.Equal(2, opts.Retry.MaxRetryAttempts);
        Assert.Equal(TimeSpan.FromMilliseconds(300), opts.Retry.Delay);
        Assert.Equal(DelayBackoffType.Exponential, opts.Retry.BackoffType);
        Assert.True(opts.Retry.UseJitter);
        Assert.Equal(TimeSpan.FromSeconds(2), opts.Retry.MaxDelay);
        Assert.Equal(TimeSpan.FromSeconds(3), opts.Retry.MaxRetryAfterDelay);
        Assert.Equal(RetrySafetyMode.SafeMethodsOnly, opts.Retry.SafetyMode);
        Assert.Equal(0.20, opts.CircuitBreaker.FailureRatio);
        Assert.Equal(20, opts.CircuitBreaker.MinimumThroughput);
        Assert.Equal(TimeSpan.FromSeconds(15), opts.CircuitBreaker.SamplingDuration);
        Assert.Equal(TimeSpan.FromSeconds(15), opts.CircuitBreaker.BreakDuration);
        Assert.Equal(TimeSpan.FromSeconds(2), opts.Transport.ConnectTimeout);
        Assert.False(opts.Transport.UseCookies);
        Assert.False(opts.Transport.AllowAutoRedirect);
    }

    [Fact]
    public void CreatePreset_BackgroundJob_MatchesContractDefaults()
    {
        var opts = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.BackgroundJob);

        Assert.Equal(ResilientHttpClientProfile.BackgroundJob, opts.Profile);
        Assert.Equal(TimeSpan.FromSeconds(120), opts.TotalRequestTimeout);
        Assert.True(opts.TotalRequestTimeout > TimeSpan.FromSeconds(100));
        Assert.Equal(TimeSpan.FromSeconds(30), opts.AttemptTimeout);
        Assert.Equal(4, opts.Retry.MaxRetryAttempts);
        Assert.Equal(TimeSpan.FromSeconds(2), opts.Retry.Delay);
        Assert.Equal(DelayBackoffType.Exponential, opts.Retry.BackoffType);
        Assert.True(opts.Retry.UseJitter);
        Assert.Equal(TimeSpan.FromSeconds(30), opts.Retry.MaxDelay);
        Assert.Equal(TimeSpan.FromSeconds(30), opts.Retry.MaxRetryAfterDelay);
        Assert.Equal(RetrySafetyMode.SafeMethodsOrIdempotencyKey, opts.Retry.SafetyMode);
        Assert.Equal(0.25, opts.CircuitBreaker.FailureRatio);
        Assert.Equal(20, opts.CircuitBreaker.MinimumThroughput);
        Assert.Equal(TimeSpan.FromSeconds(60), opts.CircuitBreaker.SamplingDuration);
        Assert.Equal(TimeSpan.FromSeconds(30), opts.CircuitBreaker.BreakDuration);
        Assert.Equal(TimeSpan.FromSeconds(10), opts.Transport.ConnectTimeout);
        Assert.False(opts.Transport.UseCookies);
        Assert.False(opts.Transport.AllowAutoRedirect);
    }

    [Fact]
    public void AddResilientHttpClientPack_RegistersDefaultsWithInfiniteHttpClientTimeout()
    {
        var services = new ServiceCollection();
        services.AddResilientHttpClientPack(options =>
        {
            options.ExternalAuth.BaseAddress = new Uri("https://auth.example.test");
            options.ExternalApi.BaseAddress = new Uri("https://api.example.test");
            options.Clients["BatchWorker"] = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.BackgroundJob);
            options.Clients["BatchWorker"].BaseAddress = new Uri("https://batch.example.test");
        });

        using var sp = services.BuildServiceProvider();
        var factory = sp.GetRequiredService<IHttpClientFactory>();

        using var authClient = factory.CreateClient(ResilientHttpClientNames.ExternalAuth);
        using var apiClient = factory.CreateClient(ResilientHttpClientNames.ExternalApi);
        using var batchClient = factory.CreateClient("BatchWorker");

        Assert.Equal(Timeout.InfiniteTimeSpan, authClient.Timeout);
        Assert.Equal(Timeout.InfiniteTimeSpan, apiClient.Timeout);
        Assert.Equal(Timeout.InfiniteTimeSpan, batchClient.Timeout);
        Assert.Equal(new Uri("https://auth.example.test"), authClient.BaseAddress);
        Assert.Equal(new Uri("https://api.example.test"), apiClient.BaseAddress);
        Assert.Equal(new Uri("https://batch.example.test"), batchClient.BaseAddress);

        var monitor = sp.GetRequiredService<IOptionsMonitor<ResilientHttpClientOptions>>();
        Assert.Equal(ResilientHttpClientProfile.FastFail, monitor.Get(ResilientHttpClientNames.ExternalAuth).Profile);
        Assert.Equal(ResilientHttpClientProfile.Standard, monitor.Get(ResilientHttpClientNames.ExternalApi).Profile);
        Assert.Equal(ResilientHttpClientProfile.BackgroundJob, monitor.Get("BatchWorker").Profile);
    }

    [Fact]
    public async Task AddResilientHttpClientPack_WithIConfiguration_BindsPresetsAndSupportsDynamicReload()
    {
        var source = new MemoryConfigurationSource
        {
            InitialData = new Dictionary<string, string?>
            {
                ["ResilientHttpClientPack:RegisterDefaultClients"] = "true",
                ["ResilientHttpClientPack:ExternalAuth:BaseAddress"] = "https://auth-v1.example.test",
                ["ResilientHttpClientPack:ExternalApi:BaseAddress"] = "https://api-v1.example.test",
                ["ResilientHttpClientPack:Clients:SlowBatch:Profile"] = "BackgroundJob",
                ["ResilientHttpClientPack:Clients:SlowBatch:BaseAddress"] = "https://batch-v1.example.test",
                ["ResilientHttpClientPack:Clients:SlowBatch:AdditionalRedactedHeaders:0"] = "X-Batch-Secret",
                ["ResilientHttpClientPack:Clients:DynamicClient:AttemptTimeout"] = "00:00:05",
                ["ResilientHttpClientPack:Clients:DynamicClient:TotalRequestTimeout"] = "00:00:20",
                ["ResilientHttpClientPack:Clients:DynamicClient:Retry:MaxRetryAttempts"] = "1",
                ["ResilientHttpClientPack:Clients:DynamicClient:Retry:Delay"] = "00:00:00.001"
            }
        };

        var configRoot = new ConfigurationBuilder().Add(source).Build();

        int callCount = 0;
        var services = new ServiceCollection();
        services.AddResilientHttpClientPack(configRoot);
        services.AddHttpClient("DynamicClient")
            .ConfigurePrimaryHttpMessageHandler(() => new StubHttpMessageHandler(_ =>
            {
                Interlocked.Increment(ref callCount);
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }));

        using var sp = services.BuildServiceProvider();
        var monitor = sp.GetRequiredService<IOptionsMonitor<ResilientHttpClientOptions>>();

        var batchOpts = monitor.Get("SlowBatch");
        Assert.Equal(ResilientHttpClientProfile.BackgroundJob, batchOpts.Profile);
        Assert.Equal(TimeSpan.FromSeconds(120), batchOpts.TotalRequestTimeout);
        Assert.Contains("X-Batch-Secret", batchOpts.AdditionalRedactedHeaders);

        var factory = sp.GetRequiredService<IHttpClientFactory>();
        using var client = factory.CreateClient("DynamicClient");
        using var resp1 = await client.GetAsync(new Uri("https://example.test/v1"));
        Assert.Equal(2, callCount); // 1 initial + 1 retry

        // Trigger dynamic reload changing MaxRetryAttempts from 1 to 3
        callCount = 0;
        configRoot["ResilientHttpClientPack:Clients:DynamicClient:Retry:MaxRetryAttempts"] = "3";
        configRoot.Reload();

        // Give pipeline registry a brief tick to process change token if async
        Assert.Equal(3, monitor.Get("DynamicClient").Retry.MaxRetryAttempts);
        using var resp2 = await client.GetAsync(new Uri("https://example.test/v2"));
        Assert.Equal(4, callCount); // 1 initial + 3 retries after reload
    }

    [Fact]
    public async Task AddToolkitResilience_PreservesTestServerPrimaryHandler()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        using var app = builder.Build();
        app.MapGet("/ping", () => Results.Ok("pong"));
        await app.StartAsync();

        var testServer = app.GetTestServer();
        var services = new ServiceCollection();
        services.AddHttpClient("TestServerClient", c => c.BaseAddress = testServer.BaseAddress)
            .ConfigurePrimaryHttpMessageHandler(() => testServer.CreateHandler())
            .AddToolkitStandardResilience();

        using var sp = services.BuildServiceProvider();
        using var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient("TestServerClient");

        Assert.Equal(Timeout.InfiniteTimeSpan, client.Timeout);
        using var response = await client.GetAsync(new Uri("/ping", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("pong", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public void AddResilientHttpClientPack_RegisterDefaultClientsFalse_OnlyRegistersCustomClients()
    {
        var services = new ServiceCollection();
        services.AddResilientHttpClientPack(options =>
        {
            options.RegisterDefaultClients = false;
            options.Clients["CustomOnly"] = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.FastFail);
        });

        using var sp = services.BuildServiceProvider();
        var monitor = sp.GetRequiredService<IOptionsMonitor<ResilientHttpClientOptions>>();
        Assert.Equal(ResilientHttpClientProfile.FastFail, monitor.Get("CustomOnly").Profile);

        var factory = sp.GetRequiredService<IHttpClientFactory>();
        using var custom = factory.CreateClient("CustomOnly");
        Assert.Equal(Timeout.InfiniteTimeSpan, custom.Timeout);
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(responder(request));
        }
    }
}
