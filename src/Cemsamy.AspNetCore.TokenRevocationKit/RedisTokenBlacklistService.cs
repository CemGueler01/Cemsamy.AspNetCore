using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Redis-backed token revocation store for distributed environments with configurable
/// <see cref="TokenRevocationFailureMode"/> behavior and monotonic TTL preservation.
/// </summary>
public sealed partial class RedisTokenBlacklistService : ITokenBlacklistService
{
    private readonly ITokenRevocationRedisStore _redisStore;
    private readonly ILogger<RedisTokenBlacklistService> _logger;
    private readonly TokenRevocationOptions _options;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="RedisTokenBlacklistService"/> class.
    /// </summary>
    /// <param name="redisStore">The Redis revocation store abstraction.</param>
    /// <param name="options">The token revocation options.</param>
    /// <param name="timeProvider">The time provider for deterministic expiration calculations.</param>
    /// <param name="logger">The logger instance.</param>
    public RedisTokenBlacklistService(
        ITokenRevocationRedisStore redisStore,
        IOptions<TokenRevocationOptions> options,
        TimeProvider timeProvider,
        ILogger<RedisTokenBlacklistService> logger)
    {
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
            out _,
            out var effectiveExpiresAt,
            out var effectiveTtl);

        await PersistAsync(token, effectiveExpiresAt, effectiveTtl, cancellationToken).ConfigureAwait(false);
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
                out _,
                out var effectiveExpiresAt,
                out var effectiveTtl))
        {
            return;
        }

        await PersistAsync(token, effectiveExpiresAt, effectiveTtl, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        cancellationToken.ThrowIfCancellationRequested();

        var key = TokenHashUtility.ComputePrefixedKey(token, _options.KeyPrefix, _options.HashKey);

        try
        {
            var result = await _redisStore.TryGetRevocationAsync(key, cancellationToken).ConfigureAwait(false);
            if (!result.Found)
            {
                return false;
            }

            if (result.ExpiresAtUnixMilliseconds > 0)
            {
                var nowMs = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds();
                return result.ExpiresAtUnixMilliseconds > nowMs;
            }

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

    private async Task PersistAsync(
        string token,
        DateTimeOffset effectiveExpiresAt,
        TimeSpan effectiveTtl,
        CancellationToken cancellationToken)
    {
        var key = TokenHashUtility.ComputePrefixedKey(token, _options.KeyPrefix, _options.HashKey);
        var expiresAtUnixMs = effectiveExpiresAt.ToUnixTimeMilliseconds();

        try
        {
            await _redisStore.SetRevocationAsync(key, expiresAtUnixMs, effectiveTtl, cancellationToken)
                .ConfigureAwait(false);
            LogTokenBlacklisted(_logger, effectiveTtl);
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

    [LoggerMessage(
        EventId = 3201,
        Level = LogLevel.Debug,
        Message = "Token revocation persisted in Redis for {EffectiveTtl}.")]
    private static partial void LogTokenBlacklisted(ILogger logger, TimeSpan effectiveTtl);
}
