using System.Collections.Concurrent;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Simple in-memory token revocation store for local development and small deployments.
/// </summary>
public sealed class InMemoryTokenBlacklistService : ITokenBlacklistService
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _entries = new();

    /// <inheritdoc />
    public Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        if (expiry <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(expiry), "Expiry must be greater than zero.");
        }

        CleanupExpiredEntries();
        _entries[TokenHashUtility.Hash(token)] = DateTimeOffset.UtcNow.Add(expiry);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);

        CleanupExpiredEntries();

        var key = TokenHashUtility.Hash(token);
        return Task.FromResult(_entries.TryGetValue(key, out var expiresAt) && expiresAt > DateTimeOffset.UtcNow);
    }

    private void CleanupExpiredEntries()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var entry in _entries)
        {
            if (entry.Value <= now)
            {
                _entries.TryRemove(entry.Key, out _);
            }
        }
    }
}
