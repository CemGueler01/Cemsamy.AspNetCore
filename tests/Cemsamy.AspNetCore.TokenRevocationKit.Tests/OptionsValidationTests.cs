using System.Reflection;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using StackExchange.Redis;
using Xunit;

namespace Cemsamy.AspNetCore.TokenRevocationKit.Tests;

public sealed class OptionsValidationTests
{
    [Fact]
    public void TokenRevocationOptions_Defaults_AreHardened()
    {
        var options = new TokenRevocationOptions();

        Assert.Equal(TokenRevocationProvider.InMemory, options.Provider);
        Assert.Equal(TokenRevocationFailureMode.FailClosed, options.FailureMode);
        Assert.Null(options.RedisConnectionString);
        Assert.False(options.UseExistingConnectionMultiplexer);
        Assert.Equal("token-revocation:blacklist:", options.KeyPrefix);
        Assert.Null(options.HashKey);
        Assert.Equal(100_000, options.MaxInMemoryEntries);
        Assert.Equal(TimeSpan.FromMinutes(1), options.InMemoryCleanupInterval);
        Assert.Equal(TimeSpan.FromDays(30), options.MaxEntryTtl);
        Assert.Equal(TimeSpan.Zero, options.ClockSkewBuffer);
        Assert.Equal(TimeSpan.FromMinutes(15), options.HybridL1MaxTtl);
    }

    [Theory]
    [InlineData((TokenRevocationProvider)99)]
    [InlineData((TokenRevocationProvider)(-1))]
    public void ValidateOnStart_InvalidProviderEnum_FailsFast(TokenRevocationProvider invalidProvider)
    {
        var services = new ServiceCollection();
        services.AddTokenRevocationKit(opts => opts.Provider = invalidProvider);

        using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        Assert.Throws<OptionsValidationException>(() => startupValidator.Validate());
    }

    [Fact]
    public void ValidateOnStart_InvalidFailureModeEnum_FailsFast()
    {
        var services = new ServiceCollection();
        services.AddTokenRevocationKit(opts => opts.FailureMode = (TokenRevocationFailureMode)42);

        using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        Assert.Throws<OptionsValidationException>(() => startupValidator.Validate());
    }

    [Theory]
    [InlineData(TokenRevocationProvider.Redis)]
    [InlineData(TokenRevocationProvider.Hybrid)]
    public void ValidateOnStart_RedisOrHybridWithoutConnectionStringOrExistingMultiplexer_FailsFast(
        TokenRevocationProvider providerMode)
    {
        var services = new ServiceCollection();
        services.AddTokenRevocationKit(opts =>
        {
            opts.Provider = providerMode;
            opts.RedisConnectionString = "   ";
            opts.UseExistingConnectionMultiplexer = false;
        });

        using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        Assert.Throws<OptionsValidationException>(() => startupValidator.Validate());
    }

    [Theory]
    [InlineData(TokenRevocationProvider.Redis)]
    [InlineData(TokenRevocationProvider.Hybrid)]
    public void ValidateOnStart_RedisOrHybridWithExistingMultiplexer_AllowsNullConnectionString(
        TokenRevocationProvider providerMode)
    {
        var services = new ServiceCollection();
        services.AddTokenRevocationKit(opts =>
        {
            opts.Provider = providerMode;
            opts.UseExistingConnectionMultiplexer = true;
            opts.RedisConnectionString = null;
        });

        using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();
        startupValidator.Validate();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("prefix\r\ninjection:")]
    [InlineData("prefix\0null:")]
    [InlineData("prefix with space:")]
    public void ValidateOnStart_InvalidOrInjectionKeyPrefix_FailsFast(string badPrefix)
    {
        var services = new ServiceCollection();
        services.AddTokenRevocationKit(opts => opts.KeyPrefix = badPrefix);

        using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        Assert.Throws<OptionsValidationException>(() => startupValidator.Validate());
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("too-short-key")]
    public void ValidateOnStart_InvalidHashKey_FailsFast(string badHashKey)
    {
        var services = new ServiceCollection();
        services.AddTokenRevocationKit(opts => opts.HashKey = badHashKey);

        using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();

        Assert.Throws<OptionsValidationException>(() => startupValidator.Validate());
    }

    [Fact]
    public void ValidateOnStart_NumericAndDurationBounds_Enforced()
    {
        var validator = new TokenRevocationOptionsValidator();

        Assert.True(validator.Validate(null, new TokenRevocationOptions { MaxInMemoryEntries = 0 }).Failed);
        Assert.True(validator.Validate(null, new TokenRevocationOptions { InMemoryCleanupInterval = TimeSpan.Zero }).Failed);
        Assert.True(validator.Validate(null, new TokenRevocationOptions { MaxEntryTtl = TimeSpan.Zero }).Failed);
        Assert.True(validator.Validate(null, new TokenRevocationOptions { ClockSkewBuffer = TimeSpan.FromSeconds(-1) }).Failed);
        Assert.True(validator.Validate(null, new TokenRevocationOptions { ClockSkewBuffer = TimeSpan.FromHours(2) }).Failed);
        Assert.True(validator.Validate(null, new TokenRevocationOptions { HybridL1MaxTtl = TimeSpan.Zero }).Failed);
        Assert.True(validator.Validate(null, new TokenRevocationOptions { HashKey = "valid-hmac-secret-key-16-bytes!" }).Succeeded);
    }

    [Fact]
    public void AddTokenRevocationKit_DoesNotHijackOrMutateHostDistributedMemoryCache()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDistributedMemoryCache();
        services.AddSingleton<ITokenRevocationRedisStore>(new FakeRedisRevocationStore());
        services.AddTokenRevocationKit(opts =>
        {
            opts.Provider = TokenRevocationProvider.Redis;
            opts.RedisConnectionString = "localhost:6379";
        });

        using var provider = services.BuildServiceProvider();
        var distributedCache = provider.GetRequiredService<IDistributedCache>();
        var blacklist = provider.GetRequiredService<ITokenBlacklistService>();

        Assert.IsType<MemoryDistributedCache>(distributedCache);
        Assert.IsType<RedisTokenBlacklistService>(blacklist);
    }

    [Fact]
    public void AddTokenRevocationKit_ConfigurationAndDelegateOverloads_BindAndConfigureIdempotently()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["TokenRevocation:Provider"] = "Hybrid",
                ["TokenRevocation:FailureMode"] = "Throw",
                ["TokenRevocation:RedisConnectionString"] = "localhost:6379",
                ["TokenRevocation:KeyPrefix"] = "custom:revoked:",
                ["TokenRevocation:MaxInMemoryEntries"] = "500"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ITokenRevocationRedisStore>(new FakeRedisRevocationStore());
        services.AddTokenRevocationKit(config, opts => opts.ClockSkewBuffer = TimeSpan.FromSeconds(10));
        services.AddTokenRevocationKit(opts => opts.HybridL1MaxTtl = TimeSpan.FromMinutes(5));

        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<TokenRevocationOptions>>().Value;
        var service = provider.GetRequiredService<ITokenBlacklistService>();

        Assert.Equal(TokenRevocationProvider.Hybrid, options.Provider);
        Assert.Equal(TokenRevocationFailureMode.Throw, options.FailureMode);
        Assert.Equal("custom:revoked:", options.KeyPrefix);
        Assert.Equal(500, options.MaxInMemoryEntries);
        Assert.Equal(TimeSpan.FromSeconds(10), options.ClockSkewBuffer);
        Assert.Equal(TimeSpan.FromMinutes(5), options.HybridL1MaxTtl);
        Assert.IsType<HybridTokenBlacklistService>(service);
    }

    [Fact]
    public async Task DisposalOwnership_ExistingMultiplexerIsNeverDisposedByProvider()
    {
        var hostMultiplexer = DispatchProxy.Create<IConnectionMultiplexer, TrackingMultiplexerProxy>();
        var tracker = (TrackingMultiplexerProxy)(object)hostMultiplexer;

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(hostMultiplexer);
        services.AddTokenRevocationKit(opts =>
        {
            opts.Provider = TokenRevocationProvider.Redis;
            opts.UseExistingConnectionMultiplexer = true;
        });

        await using (var provider = services.BuildServiceProvider())
        {
            var blacklist = provider.GetRequiredService<ITokenBlacklistService>();
            Assert.IsType<RedisTokenBlacklistService>(blacklist);
        }

        Assert.False(tracker.WasDisposed);
        Assert.False(tracker.WasDisposedAsync);
    }

    [Fact]
    public void KitOwnedRedisConnectionHolder_DisposesCreatedMultiplexer()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddTokenRevocationKit(opts =>
        {
            opts.Provider = TokenRevocationProvider.Redis;
            opts.RedisConnectionString = "127.0.0.1:6399,abortConnect=false,connectTimeout=50";
        });

        using var provider = services.BuildServiceProvider();
        var blacklist = provider.GetRequiredService<ITokenBlacklistService>();
        Assert.IsType<RedisTokenBlacklistService>(blacklist);

        var holder = provider.GetRequiredService<KitOwnedRedisConnectionHolder>();
        var multiplexer = holder.GetConnection();
        Assert.NotNull(multiplexer);
        Assert.False(holder.IsDisposed);

        provider.Dispose();

        Assert.True(holder.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => holder.GetConnection());
        Assert.Throws<ObjectDisposedException>(() => multiplexer.GetDatabase().StringGet("probe"));
    }
}

public class TrackingMultiplexerProxy : DispatchProxy
{
    public bool WasDisposed { get; private set; }
    public bool WasDisposedAsync { get; private set; }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        if (targetMethod?.Name == nameof(IDisposable.Dispose))
        {
            WasDisposed = true;
            return null;
        }

        if (targetMethod?.Name == nameof(IAsyncDisposable.DisposeAsync))
        {
            WasDisposedAsync = true;
            return ValueTask.CompletedTask;
        }

        if (targetMethod?.Name == nameof(IConnectionMultiplexer.GetDatabase))
        {
            return DispatchProxy.Create<IDatabase, NoOpDatabaseProxy>();
        }

        return null;
    }
}

public class NoOpDatabaseProxy : DispatchProxy
{
    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => null;
}
