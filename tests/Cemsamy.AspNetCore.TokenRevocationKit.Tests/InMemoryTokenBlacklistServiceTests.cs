using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Cemsamy.AspNetCore.TokenRevocationKit.Tests;

public sealed class InMemoryTokenBlacklistServiceTests
{
    [Fact]
    public async Task BlacklistAndQuery_RoundTripAndFakeTimeProviderExpiry_Works()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new TokenRevocationOptions());
        var service = new InMemoryTokenBlacklistService(options, timeProvider);

        const string token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig";
        Assert.False(await service.IsBlacklistedAsync(token));

        await service.BlacklistTokenAsync(token, TimeSpan.FromMinutes(10));
        Assert.True(await service.IsBlacklistedAsync(token));

        timeProvider.Advance(TimeSpan.FromMinutes(9));
        Assert.True(await service.IsBlacklistedAsync(token));

        timeProvider.Advance(TimeSpan.FromMinutes(1));
        Assert.False(await service.IsBlacklistedAsync(token));
    }

    [Fact]
    public async Task BlacklistTokenAsync_DateTimeOffsetOverload_SkipsAlreadyExpiredTokens()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new TokenRevocationOptions());
        var service = new InMemoryTokenBlacklistService(options, timeProvider);

        await service.BlacklistTokenAsync("expired-token", timeProvider.GetUtcNow().AddMinutes(-5));
        await service.BlacklistTokenAsync("boundary-token", timeProvider.GetUtcNow());

        Assert.False(await service.IsBlacklistedAsync("expired-token"));
        Assert.False(await service.IsBlacklistedAsync("boundary-token"));
        Assert.Equal(0, service.EntryCount);

        await service.BlacklistTokenAsync("active-token", timeProvider.GetUtcNow().AddMinutes(5));
        Assert.True(await service.IsBlacklistedAsync("active-token"));
    }

    [Fact]
    public async Task BlacklistTokenAsync_MonotonicTtlExtension_NeverShortensExistingTtl()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new TokenRevocationOptions());
        var service = new InMemoryTokenBlacklistService(options, timeProvider);

        await service.BlacklistTokenAsync("token-1", TimeSpan.FromMinutes(15));
        await service.BlacklistTokenAsync("token-1", TimeSpan.FromMinutes(2));

        timeProvider.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await service.IsBlacklistedAsync("token-1"));

        // Extending to a longer TTL works
        await service.BlacklistTokenAsync("token-1", TimeSpan.FromMinutes(20));
        timeProvider.Advance(TimeSpan.FromMinutes(15));
        Assert.True(await service.IsBlacklistedAsync("token-1"));

        timeProvider.Advance(TimeSpan.FromMinutes(6));
        Assert.False(await service.IsBlacklistedAsync("token-1"));
    }

    [Fact]
    public async Task BlacklistTokenAsync_MaxEntryTtlAndClockSkewBuffer_ClampWithoutOverflow()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new TokenRevocationOptions
        {
            MaxEntryTtl = TimeSpan.FromMinutes(30),
            ClockSkewBuffer = TimeSpan.FromSeconds(30)
        });
        var service = new InMemoryTokenBlacklistService(options, timeProvider);

        await service.BlacklistTokenAsync("max-value-token", TimeSpan.MaxValue);
        await service.BlacklistTokenAsync("skew-token", TimeSpan.FromMinutes(5));

        timeProvider.Advance(TimeSpan.FromMinutes(5).Add(TimeSpan.FromSeconds(15)));
        Assert.True(await service.IsBlacklistedAsync("skew-token"));
        timeProvider.Advance(TimeSpan.FromSeconds(20));
        Assert.False(await service.IsBlacklistedAsync("skew-token"));

        timeProvider.Advance(TimeSpan.FromMinutes(24));
        Assert.True(await service.IsBlacklistedAsync("max-value-token"));
        timeProvider.Advance(TimeSpan.FromMinutes(2));
        Assert.False(await service.IsBlacklistedAsync("max-value-token"));
    }

    [Fact]
    public async Task MaxInMemoryEntries_EnforcedAndReclaimedAfterSweep()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new TokenRevocationOptions
        {
            MaxInMemoryEntries = 3,
            InMemoryCleanupInterval = TimeSpan.FromMinutes(5)
        });
        var service = new InMemoryTokenBlacklistService(options, timeProvider);

        await service.BlacklistTokenAsync("t1", TimeSpan.FromMinutes(1));
        await service.BlacklistTokenAsync("t2", TimeSpan.FromMinutes(1));
        await service.BlacklistTokenAsync("t3", TimeSpan.FromMinutes(1));

        // Re-revoking an existing key does not consume an additional slot
        await service.BlacklistTokenAsync("t1", TimeSpan.FromMinutes(2));

        await Assert.ThrowsAsync<TokenRevocationCapacityExceededException>(() =>
            service.BlacklistTokenAsync("t4", TimeSpan.FromMinutes(1)));

        // Advance past t2/t3 expiry; opportunistic sweep reclaims capacity
        timeProvider.Advance(TimeSpan.FromMinutes(1).Add(TimeSpan.FromSeconds(1)));
        await service.BlacklistTokenAsync("t4", TimeSpan.FromMinutes(5));

        Assert.True(await service.IsBlacklistedAsync("t4"));
        Assert.True(await service.IsBlacklistedAsync("t1"));
        Assert.False(await service.IsBlacklistedAsync("t2"));
    }

    [Fact]
    public async Task ConcurrentCleanupAndReRevocation_NoToctouDeletionRace()
    {
        var timeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new TokenRevocationOptions
        {
            MaxInMemoryEntries = 1000,
            InMemoryCleanupInterval = TimeSpan.FromMilliseconds(1)
        });
        var service = new InMemoryTokenBlacklistService(options, timeProvider);

        const int keyCount = 10;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));

        // Continuously re-revoke keys with long TTL while another task advances time and triggers sweeps
        var writerTask = Task.Run(async () =>
        {
            for (var round = 0; round < 200; round++)
            {
                for (var i = 0; i < keyCount; i++)
                {
                    await service.BlacklistTokenAsync($"race-key-{i}", TimeSpan.FromHours(1), cts.Token);
                }
            }
        });

        var sweeperTask = Task.Run(async () =>
        {
            for (var round = 0; round < 200; round++)
            {
                timeProvider.Advance(TimeSpan.FromMilliseconds(5));
                for (var i = 0; i < keyCount; i++)
                {
                    _ = await service.IsBlacklistedAsync($"race-key-{i}", cts.Token);
                }
            }
        });

        await Task.WhenAll(writerTask, sweeperTask);

        for (var i = 0; i < keyCount; i++)
        {
            Assert.True(await service.IsBlacklistedAsync($"race-key-{i}"));
        }
    }

    [Fact]
    public void TokenHashUtility_Sha256VsHmacAndLargeToken_ProducesExpectedLowercaseHexWithSinglePrefix()
    {
        var largeToken = new string('A', 6000);
        var shaKey = TokenHashUtility.ComputePrefixedKey(largeToken, "token-revocation:blacklist:", null);
        var hmacKey = TokenHashUtility.ComputePrefixedKey(
            largeToken,
            "token-revocation:blacklist:",
            "super-secret-hmac-key-123456");

        Assert.StartsWith("token-revocation:blacklist:", shaKey, StringComparison.Ordinal);
        Assert.DoesNotContain("token-revocation:blacklist:token-revocation:", shaKey, StringComparison.Ordinal);
        Assert.Equal("token-revocation:blacklist:".Length + 64, shaKey.Length);
        Assert.Equal("token-revocation:blacklist:".Length + 64, hmacKey.Length);
        Assert.NotEqual(shaKey, hmacKey);
        Assert.Equal(shaKey, shaKey.ToLowerInvariant());
        Assert.Equal(hmacKey, hmacKey.ToLowerInvariant());
    }

    [Fact]
    public async Task InMemory_CanceledToken_ThrowsOperationCanceledException()
    {
        var service = new InMemoryTokenBlacklistService(Options.Create(new TokenRevocationOptions()), new FakeTimeProvider());
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            service.BlacklistTokenAsync("token", TimeSpan.FromMinutes(1), cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            service.BlacklistTokenAsync("token", DateTimeOffset.UtcNow.AddMinutes(1), cts.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            service.IsBlacklistedAsync("token", cts.Token));
    }
}
