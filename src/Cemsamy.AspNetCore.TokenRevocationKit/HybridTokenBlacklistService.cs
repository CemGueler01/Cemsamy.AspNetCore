using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Uses Redis for distributed consistency and an in-memory cache for local fallback.
/// </summary>
public sealed class HybridTokenBlacklistService : ITokenBlacklistService
{
    private static readonly Action<ILogger, Exception?> LogRedisWriteFailed = LoggerMessage.Define(
        LogLevel.Warning,
        new EventId(1, nameof(LogRedisWriteFailed)),
        "Redis write failed. Falling back to in-memory token revocation only.");

    private static readonly Action<ILogger, Exception?> LogRedisReadFailed = LoggerMessage.Define(
        LogLevel.Warning,
        new EventId(2, nameof(LogRedisReadFailed)),
        "Redis read failed. Falling back to in-memory token revocation only.");

    private readonly InMemoryTokenBlacklistService _inMemoryStore = new();
    private readonly IDistributedCache? _distributedCache;
    private readonly ILogger<HybridTokenBlacklistService> _logger;
    private readonly TokenRevocationOptions _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="HybridTokenBlacklistService"/> class.
    /// </summary>
    /// <param name="options">The token revocation options.</param>
    /// <param name="logger">The logger instance.</param>
    /// <param name="distributedCache">An optional distributed cache for Redis backing.</param>
    public HybridTokenBlacklistService(
        IOptions<TokenRevocationOptions> options,
        ILogger<HybridTokenBlacklistService> logger,
        IDistributedCache? distributedCache = null)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger;
        _distributedCache = distributedCache;
    }

    /// <inheritdoc />
    public async Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default)
    {
        await _inMemoryStore.BlacklistTokenAsync(token, expiry, cancellationToken);

        if (_distributedCache is null)
        {
            return;
        }

        try
        {
            await _distributedCache.SetStringAsync(
                GetCacheKey(token),
                "1",
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = expiry },
                cancellationToken);
        }
        catch (Exception exception)
        {
            LogRedisWriteFailed(_logger, exception);
        }
    }

    /// <inheritdoc />
    public async Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default)
    {
        if (await _inMemoryStore.IsBlacklistedAsync(token, cancellationToken))
        {
            return true;
        }

        if (_distributedCache is null)
        {
            return false;
        }

        try
        {
            var value = await _distributedCache.GetStringAsync(GetCacheKey(token), cancellationToken);
            return value is not null;
        }
        catch (Exception exception)
        {
            LogRedisReadFailed(_logger, exception);
            return false;
        }
    }

    private string GetCacheKey(string token)
    {
        return $"{_options.CacheKeyPrefix}{TokenHashUtility.Hash(token)}";
    }
}
