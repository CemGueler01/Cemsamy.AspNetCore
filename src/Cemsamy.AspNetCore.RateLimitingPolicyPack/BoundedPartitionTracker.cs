using System.Collections.Concurrent;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

internal sealed class BoundedPartitionTracker
{
    private readonly ConcurrentDictionary<string, long> _activePartitions = new(StringComparer.Ordinal);
    private readonly Lock _insertSync = new();
    private readonly int _maxTrackedPartitions;
    private readonly long _idleTicks;
    private readonly TimeProvider _timeProvider;
    private int _overflowLogged;

    public BoundedPartitionTracker(
        int maxTrackedPartitions,
        TimeSpan idleWindow,
        TimeProvider timeProvider)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxTrackedPartitions);
        _maxTrackedPartitions = maxTrackedPartitions;
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));

        TimeSpan effectiveIdle = idleWindow > TimeSpan.FromMinutes(1)
            ? idleWindow
            : TimeSpan.FromMinutes(1);
        _idleTicks = effectiveIdle.Ticks;
    }

    public int TrackedCount => _activePartitions.Count;

    public (string EffectiveKey, bool OverflowTriggered) ResolveOrOverflow(string partitionKey)
    {
        long nowTicks = _timeProvider.GetUtcNow().UtcTicks;

        if (_activePartitions.TryGetValue(partitionKey, out long previousTicks))
        {
            if (nowTicks != previousTicks)
            {
                _activePartitions.TryUpdate(partitionKey, nowTicks, previousTicks);
            }

            return (partitionKey, false);
        }

        lock (_insertSync)
        {
            if (_activePartitions.TryGetValue(partitionKey, out long lockedPreviousTicks))
            {
                if (nowTicks != lockedPreviousTicks)
                {
                    _activePartitions.TryUpdate(partitionKey, nowTicks, lockedPreviousTicks);
                }

                return (partitionKey, false);
            }

            if (_activePartitions.Count >= _maxTrackedPartitions)
            {
                SweepExpiredLocked(nowTicks);
            }

            if (_activePartitions.Count >= _maxTrackedPartitions)
            {
                bool shouldLog = Interlocked.Exchange(ref _overflowLogged, 1) == 0;
                return (IpAddressPartitionNormalizer.OverflowSharedKey, shouldLog);
            }

            _activePartitions[partitionKey] = nowTicks;
            return (partitionKey, false);
        }
    }

    private void SweepExpiredLocked(long nowTicks)
    {
        long cutoffTicks = nowTicks - _idleTicks;
        bool evictedAny = false;

        foreach (var entry in _activePartitions)
        {
            if (entry.Value <= cutoffTicks)
            {
                if (_activePartitions.TryRemove(entry.Key, out _))
                {
                    evictedAny = true;
                }
            }
        }

        if (evictedAny && _activePartitions.Count < _maxTrackedPartitions)
        {
            Interlocked.Exchange(ref _overflowLogged, 0);
        }
    }
}
