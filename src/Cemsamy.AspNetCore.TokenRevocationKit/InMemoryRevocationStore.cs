using System.Collections.Concurrent;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

internal sealed class InMemoryRevocationStore
{
    private readonly ConcurrentDictionary<string, long> _entries = new(StringComparer.Ordinal);
    private long _lastCleanupUtcTicks;
    private int _entryCount;

    public InMemoryRevocationStore(TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        _lastCleanupUtcTicks = timeProvider.GetUtcNow().UtcTicks;
    }

    public int Count => Volatile.Read(ref _entryCount);

    public void SetRevocation(
        string key,
        long expiresAtUtcTicks,
        long nowUtcTicks,
        int maxEntries,
        TimeSpan cleanupInterval)
    {
        MaybeSweepExpired(nowUtcTicks, cleanupInterval);

        while (true)
        {
            if (_entries.TryGetValue(key, out var existingTicks))
            {
                if (existingTicks >= expiresAtUtcTicks)
                {
                    return;
                }

                if (_entries.TryUpdate(key, expiresAtUtcTicks, existingTicks))
                {
                    return;
                }

                continue;
            }

            if (!TryReserveSlot(maxEntries, nowUtcTicks))
            {
                throw new TokenRevocationCapacityExceededException(
                    $"The in-memory token revocation store has reached its maximum capacity of {maxEntries} entries.");
            }

            if (_entries.TryAdd(key, expiresAtUtcTicks))
            {
                return;
            }

            Interlocked.Decrement(ref _entryCount);
        }
    }

    public bool TrySetRevocationBestEffort(
        string key,
        long expiresAtUtcTicks,
        long nowUtcTicks,
        int maxEntries,
        TimeSpan cleanupInterval)
    {
        MaybeSweepExpired(nowUtcTicks, cleanupInterval);

        while (true)
        {
            if (_entries.TryGetValue(key, out var existingTicks))
            {
                if (existingTicks >= expiresAtUtcTicks)
                {
                    return true;
                }

                if (_entries.TryUpdate(key, expiresAtUtcTicks, existingTicks))
                {
                    return true;
                }

                continue;
            }

            if (!TryReserveSlot(maxEntries, nowUtcTicks))
            {
                return false;
            }

            if (_entries.TryAdd(key, expiresAtUtcTicks))
            {
                return true;
            }

            Interlocked.Decrement(ref _entryCount);
        }
    }

    public bool IsRevoked(string key, long nowUtcTicks, TimeSpan cleanupInterval)
    {
        MaybeSweepExpired(nowUtcTicks, cleanupInterval);

        if (_entries.TryGetValue(key, out var expiresAtUtcTicks))
        {
            if (expiresAtUtcTicks > nowUtcTicks)
            {
                return true;
            }

            if (_entries.TryRemove(KeyValuePair.Create(key, expiresAtUtcTicks)))
            {
                Interlocked.Decrement(ref _entryCount);
            }
        }

        return false;
    }

    private bool TryReserveSlot(int maxEntries, long nowUtcTicks)
    {
        var swept = false;
        while (true)
        {
            var current = Volatile.Read(ref _entryCount);
            if (current >= maxEntries)
            {
                if (!swept)
                {
                    swept = true;
                    Volatile.Write(ref _lastCleanupUtcTicks, nowUtcTicks);
                    SweepExpired(nowUtcTicks);
                    continue;
                }

                return false;
            }

            if (Interlocked.CompareExchange(ref _entryCount, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    private void MaybeSweepExpired(long nowUtcTicks, TimeSpan cleanupInterval)
    {
        var intervalTicks = cleanupInterval.Ticks;
        if (intervalTicks <= 0)
        {
            return;
        }

        var lastTicks = Volatile.Read(ref _lastCleanupUtcTicks);
        if (nowUtcTicks - lastTicks < intervalTicks)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastCleanupUtcTicks, nowUtcTicks, lastTicks) == lastTicks)
        {
            SweepExpired(nowUtcTicks);
        }
    }

    private void SweepExpired(long nowUtcTicks)
    {
        foreach (var entry in _entries)
        {
            if (entry.Value <= nowUtcTicks &&
                _entries.TryRemove(KeyValuePair.Create(entry.Key, entry.Value)))
            {
                Interlocked.Decrement(ref _entryCount);
            }
        }
    }
}
