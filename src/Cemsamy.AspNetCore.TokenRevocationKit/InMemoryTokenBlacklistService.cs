using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Bounded, thread-safe in-memory token revocation store backed by <see cref="TimeProvider"/>
/// with throttled periodic expiration sweeps and atomic monotonic TTL extension.
/// </summary>
public sealed class InMemoryTokenBlacklistService : ITokenBlacklistService
{
    private readonly InMemoryRevocationStore _store;
    private readonly TokenRevocationOptions _options;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryTokenBlacklistService"/> class.
    /// </summary>
    /// <param name="options">The token revocation options.</param>
    /// <param name="timeProvider">An optional time provider. Defaults to <see cref="TimeProvider.System"/>.</param>
    public InMemoryTokenBlacklistService(
        IOptions<TokenRevocationOptions> options,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Value;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _store = new InMemoryRevocationStore(_timeProvider);
    }

    internal int EntryCount => _store.Count;

    /// <inheritdoc />
    public Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        cancellationToken.ThrowIfCancellationRequested();

        TokenRevocationTtlHelper.ComputeExpiration(
            _timeProvider,
            expiry,
            _options,
            out var now,
            out var expiresAt,
            out _);

        var key = TokenHashUtility.ComputePrefixedKey(token, _options.KeyPrefix, _options.HashKey);
        _store.SetRevocation(
            key,
            expiresAt.UtcTicks,
            now.UtcTicks,
            _options.MaxInMemoryEntries,
            _options.InMemoryCleanupInterval);

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task BlacklistTokenAsync(string token, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        cancellationToken.ThrowIfCancellationRequested();

        if (!TokenRevocationTtlHelper.TryComputeExpiration(
                _timeProvider,
                expiresAt,
                _options,
                out var now,
                out var effectiveExpiresAt,
                out _))
        {
            return Task.CompletedTask;
        }

        var key = TokenHashUtility.ComputePrefixedKey(token, _options.KeyPrefix, _options.HashKey);
        _store.SetRevocation(
            key,
            effectiveExpiresAt.UtcTicks,
            now.UtcTicks,
            _options.MaxInMemoryEntries,
            _options.InMemoryCleanupInterval);

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        cancellationToken.ThrowIfCancellationRequested();

        var now = _timeProvider.GetUtcNow();
        var key = TokenHashUtility.ComputePrefixedKey(token, _options.KeyPrefix, _options.HashKey);
        var revoked = _store.IsRevoked(key, now.UtcTicks, _options.InMemoryCleanupInterval);
        return Task.FromResult(revoked);
    }
}
