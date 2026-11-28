using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Combines a bounded in-memory L1 revocation cache with Redis L2 persistence.
/// Backfills L1 on positive L2 hits (capped at <see cref="TokenRevocationOptions.HybridL1MaxTtl"/>),
/// never negative-caches non-revoked tokens, and enforces <see cref="TokenRevocationOptions.FailureMode"/> on L2 errors.
/// </summary>
public sealed partial class HybridTokenBlacklistService : ITokenBlacklistService
{
    private readonly InMemoryRevocationStore _l1Store;
    private readonly ITokenRevocationRedisStore _redisStore;
    private readonly ILogger<HybridTokenBlacklistService> _logger;
    private readonly TokenRevocationOptions _options;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="HybridTokenBlacklistService"/> class.
    /// </summary>
    /// <param name="redisStore">The Redis L2 revocation store abstraction.</param>
    /// <param name="options">The token revocation options.</param>
    /// <param name="timeProvider">The time provider for deterministic expiration calculations.</param>
    /// <param name="logger">The logger instance.</param>
    public HybridTokenBlacklistService(
        ITokenRevocationRedisStore redisStore,
        IOptions<TokenRevocationOptions> options,
        TimeProvider timeProvider,
        ILogger<HybridTokenBlacklistService> logger)
        : this(
            new InMemoryRevocationStore(timeProvider),
            redisStore,
            options,
            timeProvider,
            logger)
    {
    }

    internal HybridTokenBlacklistService(
        InMemoryRevocationStore l1Store,
        ITokenRevocationRedisStore redisStore,
        IOptions<TokenRevocationOptions> options,
        TimeProvider timeProvider,
        ILogger<HybridTokenBlacklistService> logger)
    {
        _l1Store = l1Store ?? throw new ArgumentNullException(nameof(l1Store));
        _redisStore = redisStore ?? throw new ArgumentNullException(nameof(redisStore));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public async Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        cancellationToken.ThrowIfCancellationRequested();

        TokenRevocationTtlHelper.ComputeExpiration(
            _timeProvider,
            expiry,
            _options,
            out var now,
            out var effectiveExpiresAt,
            out var effectiveTtl);

        await PersistBothAsync(token, now, effectiveExpiresAt, effectiveTtl, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task BlacklistTokenAsync(string token, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        cancellationToken.ThrowIfCancellationRequested();

        if (!TokenRevocationTtlHelper.TryComputeExpiration(
                _timeProvider,
                expiresAt,
                _options,
                out var now,
                out var effectiveExpiresAt,
                out var effectiveTtl))
        {
            return;
        }

        await PersistBothAsync(token, now, effectiveExpiresAt, effectiveTtl, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        cancellationToken.ThrowIfCancellationRequested();

        var key = TokenHashUtility.ComputePrefixedKey(token, _options.KeyPrefix, _options.HashKey);
        var now = _timeProvider.GetUtcNow();

        if (_l1Store.IsRevoked(key, now.UtcTicks, _options.InMemoryCleanupInterval))
        {
            return true;
        }

        try
        {
            var result = await _redisStore.TryGetRevocationAsync(key, cancellationToken).ConfigureAwait(false);
            if (!result.Found)
            {
                return false;
            }

            var currentNow = _timeProvider.GetUtcNow();
            DateTimeOffset l2ExpiresAt;
            if (result.ExpiresAtUnixMilliseconds > 0)
            {
                l2ExpiresAt = DateTimeOffset.FromUnixTimeMilliseconds(result.ExpiresAtUnixMilliseconds);
                if (l2ExpiresAt <= currentNow)
                {
                    return false;
                }
            }
            else
            {
                l2ExpiresAt = currentNow.Add(_options.HybridL1MaxTtl);
            }

            BackfillL1(key, currentNow, l2ExpiresAt);
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return TokenRevocationFailurePolicy.HandleReadFailure(_logger, _options.FailureMode, ex);
        }
    }

    private async Task PersistBothAsync(
        string token,
        DateTimeOffset now,
        DateTimeOffset effectiveExpiresAt,
        TimeSpan effectiveTtl,
        CancellationToken cancellationToken)
    {
        var key = TokenHashUtility.ComputePrefixedKey(token, _options.KeyPrefix, _options.HashKey);

        var l1Ttl = effectiveTtl <= _options.HybridL1MaxTtl ? effectiveTtl : _options.HybridL1MaxTtl;
        var l1ExpiresAt = now.Add(l1Ttl);
        _l1Store.SetRevocation(
            key,
            l1ExpiresAt.UtcTicks,
            now.UtcTicks,
            _options.MaxInMemoryEntries,
            _options.InMemoryCleanupInterval);

        var expiresAtUnixMs = effectiveExpiresAt.ToUnixTimeMilliseconds();

        try
        {
            await _redisStore.SetRevocationAsync(key, expiresAtUnixMs, effectiveTtl, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            TokenRevocationFailurePolicy.HandleWriteFailure(_logger, _options.FailureMode, ex);
        }
    }

    private void BackfillL1(string key, DateTimeOffset now, DateTimeOffset l2ExpiresAt)
    {
        var remaining = l2ExpiresAt - now;
        if (remaining <= TimeSpan.Zero)
        {
            return;
        }

        var l1Ttl = remaining <= _options.HybridL1MaxTtl ? remaining : _options.HybridL1MaxTtl;
        var l1ExpiresAt = now.Add(l1Ttl);

        if (!_l1Store.TrySetRevocationBestEffort(
                key,
                l1ExpiresAt.UtcTicks,
                now.UtcTicks,
                _options.MaxInMemoryEntries,
                _options.InMemoryCleanupInterval))
        {
            LogL1BackfillCapacityReached(_logger, _options.MaxInMemoryEntries);
        }
    }

    [LoggerMessage(
        EventId = 3301,
        Level = LogLevel.Warning,
        Message = "Skipped Hybrid L1 backfill because in-memory store reached MaxInMemoryEntries ({MaxEntries}).")]
    private static partial void LogL1BackfillCapacityReached(ILogger logger, int maxEntries);
}
