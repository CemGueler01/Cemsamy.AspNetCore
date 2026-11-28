using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests;

public sealed class BoundedPartitionTrackerTests
{
    [Fact]
    public void ResolveOrOverflow_RoutesUnseenKeysBeyondCapToOverflowShared()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var tracker = new BoundedPartitionTracker(
            maxTrackedPartitions: 3,
            idleWindow: TimeSpan.FromMinutes(1),
            timeProvider: time);

        (string k1, bool ov1) = tracker.ResolveOrOverflow("ip:v4:10.0.0.1/32");
        (string k2, bool ov2) = tracker.ResolveOrOverflow("ip:v4:10.0.0.2/32");
        (string k3, bool ov3) = tracker.ResolveOrOverflow("ip:v4:10.0.0.3/32");
        (string k4, bool ov4) = tracker.ResolveOrOverflow("ip:v4:10.0.0.4/32");
        (string k5, bool ov5) = tracker.ResolveOrOverflow("ip:v4:10.0.0.5/32");

        Assert.Equal("ip:v4:10.0.0.1/32", k1);
        Assert.Equal("ip:v4:10.0.0.2/32", k2);
        Assert.Equal("ip:v4:10.0.0.3/32", k3);
        Assert.False(ov1 || ov2 || ov3);

        Assert.Equal(IpAddressPartitionNormalizer.OverflowSharedKey, k4);
        Assert.True(ov4);

        Assert.Equal(IpAddressPartitionNormalizer.OverflowSharedKey, k5);
        Assert.False(ov5); // Overflow warning fires once per saturation cycle

        Assert.Equal(3, tracker.TrackedCount);

        // Already-tracked keys stay isolated
        (string existing, bool ovExisting) = tracker.ResolveOrOverflow("ip:v4:10.0.0.2/32");
        Assert.Equal("ip:v4:10.0.0.2/32", existing);
        Assert.False(ovExisting);
    }

    [Fact]
    public void ResolveOrOverflow_EvictsStaleKeysAfterIdleWindow()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var tracker = new BoundedPartitionTracker(
            maxTrackedPartitions: 2,
            idleWindow: TimeSpan.FromMinutes(2),
            timeProvider: time);

        tracker.ResolveOrOverflow("ip:v4:10.0.0.1/32");
        time.Advance(TimeSpan.FromSeconds(30));
        tracker.ResolveOrOverflow("ip:v4:10.0.0.2/32");

        // At cap: unseen key goes to overflow
        Assert.Equal(
            IpAddressPartitionNormalizer.OverflowSharedKey,
            tracker.ResolveOrOverflow("ip:v4:10.0.0.3/32").EffectiveKey);

        // Advance past key1's 2-minute idle expiry, but keep key2 alive by touching it
        time.Advance(TimeSpan.FromSeconds(95));
        Assert.Equal("ip:v4:10.0.0.2/32", tracker.ResolveOrOverflow("ip:v4:10.0.0.2/32").EffectiveKey);

        // Advance 10s more: key1 is >2m idle while key2 was touched 10s ago
        time.Advance(TimeSpan.FromSeconds(10));
        (string k3, bool ov3) = tracker.ResolveOrOverflow("ip:v4:10.0.0.3/32");

        Assert.Equal("ip:v4:10.0.0.3/32", k3);
        Assert.False(ov3);
        Assert.Equal(2, tracker.TrackedCount);
    }

    [Fact]
    public async Task ResolveOrOverflow_ConcurrentUnseenKeys_NeverExceedsCap()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        const int cap = 50;
        var tracker = new BoundedPartitionTracker(
            maxTrackedPartitions: cap,
            idleWindow: TimeSpan.FromMinutes(5),
            timeProvider: time);

        Task[] workers = Enumerable.Range(0, 20)
            .Select(workerId => Task.Run(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    tracker.ResolveOrOverflow($"ip:v4:10.{workerId}.{i}.1/32");
                }
            }))
            .ToArray();

        await Task.WhenAll(workers);

        Assert.Equal(cap, tracker.TrackedCount);
    }
}
