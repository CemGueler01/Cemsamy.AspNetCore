using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Redis-backed token revocation store for distributed environments.
/// </summary>
public sealed class RedisTokenBlacklistService : ITokenBlacklistService
{
    private static readonly Action<ILogger, TimeSpan, Exception?> LogTokenBlacklisted = LoggerMessage.Define<TimeSpan>(
        LogLevel.Debug,
        new EventId(1, nameof(LogTokenBlacklisted)),
        "Token blacklisted in Redis for {Expiry}");

    private static readonly Action<ILogger, Exception?> LogWriteError = LoggerMessage.Define(
        LogLevel.Error,
        new EventId(2, nameof(LogWriteError)),
        "Failed to write token revocation entry to Redis.");

    private static readonly Action<ILogger, Exception?> LogReadError = LoggerMessage.Define(
        LogLevel.Error,
        new EventId(3, nameof(LogReadError)),
        "Failed to read token revocation entry from Redis.");

    private readonly IDistributedCache _cache;
    private readonly ILogger<RedisTokenBlacklistService> _logger;
    private readonly TokenRevocationOptions _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="RedisTokenBlacklistService"/> class.
    /// </summary>
    /// <param name="cache">The distributed cache instance.</param>
    /// <param name="options">The token revocation options.</param>
    /// <param name="logger">The logger instance.</param>
    public RedisTokenBlacklistService(
        IDistributedCache cache,
        IOptions<TokenRevocationOptions> options,
        ILogger<RedisTokenBlacklistService> logger)
    {
        _cache = cache;
        _logger = logger;
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
    }

    /// <inheritdoc />
    public async Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        if (expiry <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(expiry), "Expiry must be greater than zero.");
        }

        var entryOptions = new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = expiry
        };

        try
        {
            await _cache.SetStringAsync(GetCacheKey(token), "1", entryOptions, cancellationToken);
            LogTokenBlacklisted(_logger, expiry, null);
        }
        catch (Exception exception)
        {
            LogWriteError(_logger, exception);
            throw;
        }
    }

    /// <inheritdoc />
    public async Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);

        try
        {
            var value = await _cache.GetStringAsync(GetCacheKey(token), cancellationToken);
            return value is not null;
        }
        catch (Exception exception)
        {
            LogReadError(_logger, exception);
            return false;
        }
    }

    private string GetCacheKey(string token)
    {
        return $"{_options.CacheKeyPrefix}{TokenHashUtility.Hash(token)}";
    }
}
