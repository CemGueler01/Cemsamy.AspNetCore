using System.Buffers.Binary;
using System.Reflection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using StackExchange.Redis;
using Xunit;

namespace Cemsamy.AspNetCore.TokenRevocationKit.Tests;

public sealed class RedisAndHybridTokenBlacklistTests
{
    [Fact]
    public async Task RedisService_RoundTripAndSinglePrefixedKey_Works()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore();
        var logger = new RecordingLogger<RedisTokenBlacklistService>();
        var service = new RedisTokenBlacklistService(
            store,
            Options.Create(new TokenRevocationOptions { Provider = TokenRevocationProvider.Redis }),
            timeProvider,
            logger);

        const string secretToken = "very-sensitive-jwt-payload-must-never-leak";
        await service.BlacklistTokenAsync(secretToken, TimeSpan.FromMinutes(10));

        Assert.Single(store.Entries);
        var storedKey = store.Entries.Keys.Single();
        Assert.StartsWith("token-revocation:blacklist:", storedKey, StringComparison.Ordinal);
        Assert.DoesNotContain(secretToken, storedKey, StringComparison.Ordinal);
        Assert.True(await service.IsBlacklistedAsync(secretToken));

        timeProvider.Advance(TimeSpan.FromMinutes(11));
        Assert.False(await service.IsBlacklistedAsync(secretToken));
    }

    [Fact]
    public async Task HybridService_WritesBoth_BackfillsL1OnL2Hit_AndNeverNegativeCaches()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore();
        var logger = new RecordingLogger<HybridTokenBlacklistService>();
        var options = Options.Create(new TokenRevocationOptions
        {
            Provider = TokenRevocationProvider.Hybrid,
            HybridL1MaxTtl = TimeSpan.FromMinutes(10),
            KeyPrefix = "trk:"
        });
        var service = new HybridTokenBlacklistService(store, options, timeProvider, logger);

        // 1. Querying a clean token returns false and NEVER negative-caches in L1
        Assert.False(await service.IsBlacklistedAsync("cross-node-token"));
        Assert.Equal(1, store.GetCallCount);

        // 2. Simulate another replica revoking the token directly in Redis L2 for 30 minutes
        var key = TokenHashUtility.ComputePrefixedKey("cross-node-token", "trk:", null);
        var l2ExpiresAt = timeProvider.GetUtcNow().AddMinutes(30);
        store.SeedEntry(key, l2ExpiresAt.ToUnixTimeMilliseconds(), TimeSpan.FromMinutes(30));

        // 3. First lookup hits L2 (since not negative-cached) and backfills L1 capped at HybridL1MaxTtl (10m)
        Assert.True(await service.IsBlacklistedAsync("cross-node-token"));
        Assert.Equal(2, store.GetCallCount);

        // 4. Subsequent lookup within L1 TTL (9m) hits L1 with ZERO extra L2 calls
        timeProvider.Advance(TimeSpan.FromMinutes(9));
        Assert.True(await service.IsBlacklistedAsync("cross-node-token"));
        Assert.Equal(2, store.GetCallCount);

        // 5. After L1 TTL (10m) expires, lookup re-queries L2, sees remaining 20m, and backfills L1 again
        timeProvider.Advance(TimeSpan.FromMinutes(2));
        Assert.True(await service.IsBlacklistedAsync("cross-node-token"));
        Assert.Equal(3, store.GetCallCount);
    }

    [Theory]
    [InlineData(TokenRevocationFailureMode.FailClosed, true)]
    [InlineData(TokenRevocationFailureMode.FailOpen, false)]
    public async Task RedisAndHybrid_ReadFailure_HonorsFailureMode(
        TokenRevocationFailureMode mode,
        bool expectedResult)
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore
        {
            OnGetAsync = (_, _) => throw new RedisConnectionException(ConnectionFailureType.UnableToConnect, "Redis down")
        };

        var options = Options.Create(new TokenRevocationOptions { FailureMode = mode });
        var redisService = new RedisTokenBlacklistService(
            store, options, timeProvider, new RecordingLogger<RedisTokenBlacklistService>());
        var hybridService = new HybridTokenBlacklistService(
            store, options, timeProvider, new RecordingLogger<HybridTokenBlacklistService>());

        Assert.Equal(expectedResult, await redisService.IsBlacklistedAsync("tok-1"));
        Assert.Equal(expectedResult, await hybridService.IsBlacklistedAsync("tok-1"));
    }

    [Fact]
    public async Task RedisAndHybrid_ThrowMode_ReadFailureThrowsStoreException()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore
        {
            OnGetAsync = (_, _) => throw new RedisTimeoutException("Timeout", CommandStatus.WaitingToBeSent)
        };

        var options = Options.Create(new TokenRevocationOptions { FailureMode = TokenRevocationFailureMode.Throw });
        var redisService = new RedisTokenBlacklistService(
            store, options, timeProvider, new RecordingLogger<RedisTokenBlacklistService>());
        var hybridService = new HybridTokenBlacklistService(
            store, options, timeProvider, new RecordingLogger<HybridTokenBlacklistService>());

        await Assert.ThrowsAsync<TokenRevocationStoreException>(() => redisService.IsBlacklistedAsync("tok-1"));
        await Assert.ThrowsAsync<TokenRevocationStoreException>(() => hybridService.IsBlacklistedAsync("tok-1"));
    }

    [Theory]
    [InlineData(TokenRevocationFailureMode.FailClosed, true)]
    [InlineData(TokenRevocationFailureMode.Throw, true)]
    [InlineData(TokenRevocationFailureMode.FailOpen, false)]
    public async Task RedisAndHybrid_WriteFailure_PreventsSilentSplitBrainUnlessFailOpen(
        TokenRevocationFailureMode mode,
        bool shouldThrow)
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new FakeRedisRevocationStore
        {
            OnSetAsync = (_, _, _, _) => throw new RedisConnectionException(ConnectionFailureType.SocketFailure, "Write failed")
        };

        var options = Options.Create(new TokenRevocationOptions { FailureMode = mode });
        var redisLogger = new RecordingLogger<RedisTokenBlacklistService>();
        var hybridLogger = new RecordingLogger<HybridTokenBlacklistService>();

        var redisService = new RedisTokenBlacklistService(store, options, timeProvider, redisLogger);
        var hybridService = new HybridTokenBlacklistService(store, options, timeProvider, hybridLogger);

        const string secretToken = "plaintext-secret-jwt-should-not-be-logged";

        if (shouldThrow)
        {
            var ex1 = await Assert.ThrowsAsync<TokenRevocationStoreException>(
                () => redisService.BlacklistTokenAsync(secretToken, TimeSpan.FromMinutes(5)));
            var ex2 = await Assert.ThrowsAsync<TokenRevocationStoreException>(
                () => hybridService.BlacklistTokenAsync(secretToken, TimeSpan.FromMinutes(5)));
            Assert.DoesNotContain(secretToken, ex1.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(secretToken, ex2.Message, StringComparison.Ordinal);
        }
        else
        {
            await redisService.BlacklistTokenAsync(secretToken, TimeSpan.FromMinutes(5));
            await hybridService.BlacklistTokenAsync(secretToken, TimeSpan.FromMinutes(5));
        }

        Assert.All(redisLogger.Messages, msg => Assert.DoesNotContain(secretToken, msg, StringComparison.Ordinal));
        Assert.All(hybridLogger.Messages, msg => Assert.DoesNotContain(secretToken, msg, StringComparison.Ordinal));
    }

    [Fact]
    public async Task RedisAndHybrid_CallerCancellation_PropagatesOperationCanceledExceptionAndLogsZeroErrors()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        using var cts = new CancellationTokenSource();

        var store = new FakeRedisRevocationStore
        {
            OnGetAsync = async (_, ct) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                return new TokenRevocationLookupResult(false, 0);
            },
            OnSetAsync = async (_, _, _, ct) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }
        };

        var options = Options.Create(new TokenRevocationOptions { FailureMode = TokenRevocationFailureMode.FailOpen });
        var redisLogger = new RecordingLogger<RedisTokenBlacklistService>();
        var hybridLogger = new RecordingLogger<HybridTokenBlacklistService>();
        var redisService = new RedisTokenBlacklistService(store, options, timeProvider, redisLogger);
        var hybridService = new HybridTokenBlacklistService(store, options, timeProvider, hybridLogger);

        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            redisService.IsBlacklistedAsync("tok", cts.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            hybridService.IsBlacklistedAsync("tok", cts.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            redisService.BlacklistTokenAsync("tok", TimeSpan.FromMinutes(1), cts.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            hybridService.BlacklistTokenAsync("tok", TimeSpan.FromMinutes(1), cts.Token));

        Assert.Empty(redisLogger.Messages);
        Assert.Empty(hybridLogger.Messages);
    }

    [Fact]
    public async Task StackExchangeRedisRevocationStore_EncodesAndDecodes8ByteBigEndianExpiry()
    {
        var proxy = DispatchProxy.Create<IDatabase, RecordingDatabaseProxy>();
        var state = (RecordingDatabaseProxy)(object)proxy;
        var store = new StackExchangeRedisRevocationStore(proxy);

        var expectedMs = new DateTimeOffset(2026, 12, 31, 23, 59, 59, TimeSpan.Zero).ToUnixTimeMilliseconds();
        await store.SetRevocationAsync("trk:abc", expectedMs, TimeSpan.FromMinutes(15));

        Assert.NotNull(state.LastScript);
        Assert.Equal("trk:abc", (string?)state.LastKeys![0]);
        var payload = (byte[]?)state.LastValues![0];
        Assert.NotNull(payload);
        Assert.Equal(8, payload.Length);
        Assert.Equal(expectedMs, BinaryPrimitives.ReadInt64BigEndian(payload));
        Assert.Equal(900_000L, (long)state.LastValues[1]);
        Assert.Equal(expectedMs, (long)state.LastValues[2]);

        state.NextGetValue = payload;
        var found = await store.TryGetRevocationAsync("trk:abc");
        Assert.True(found.Found);
        Assert.Equal(expectedMs, found.ExpiresAtUnixMilliseconds);

        state.NextGetValue = RedisValue.Null;
        var missing = await store.TryGetRevocationAsync("trk:missing");
        Assert.False(missing.Found);
    }

    [Fact]
    public void KitOwnedRedisConnectionHolder_DefaultsAbortOnConnectFailToFalse()
    {
        var parsed = KitOwnedRedisConnectionHolder.ParseConfigurationOptions("localhost:6379");

        Assert.False(parsed.AbortOnConnectFail);
    }

    [Fact]
    public void KitOwnedRedisConnectionHolder_RespectsExplicitAbortConnectTrue()
    {
        var parsed = KitOwnedRedisConnectionHolder.ParseConfigurationOptions("localhost:6379,abortConnect=true");

        Assert.True(parsed.AbortOnConnectFail);
    }
}

public class RecordingDatabaseProxy : DispatchProxy
{
    public string? LastScript { get; private set; }
    public RedisKey[]? LastKeys { get; private set; }
    public RedisValue[]? LastValues { get; private set; }
    public RedisValue NextGetValue { get; set; } = RedisValue.Null;

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        if (targetMethod?.Name == nameof(IDatabase.ScriptEvaluateAsync))
        {
            LastScript = args?[0] as string;
            LastKeys = args?[1] as RedisKey[];
            LastValues = args?[2] as RedisValue[];
            return Task.FromResult(RedisResult.Create(1));
        }

        if (targetMethod?.Name == nameof(IDatabase.StringGetAsync))
        {
            return Task.FromResult(NextGetValue);
        }

        throw new NotSupportedException($"Unexpected IDatabase call: {targetMethod?.Name}");
    }
}
