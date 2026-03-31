using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Uses Redis for distributed consistency and an in-memory cache for local fallback.
/// </summary>
public sealed class HybridTokenBlacklistService : ITokenBlacklistService
{
    private readonly InMemoryTokenBlacklistService _inMemoryStore = new();
    private readonly IDistributedCache? _distributedCache;
    private readonly ILogger<HybridTokenBlacklistService> _logger;
    private readonly TokenRevocationOptions _options;

    public HybridTokenBlacklistService(
        IOptions<TokenRevocationOptions> options,
        ILogger<HybridTokenBlacklistService> logger,
        IDistributedCache? distributedCache = null)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger;
        _distributedCache = distributedCache;
    }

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
            _logger.LogWarning(exception, "Redis write failed. Falling back to in-memory token revocation only.");
        }
    }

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
            _logger.LogWarning(exception, "Redis read failed. Falling back to in-memory token revocation only.");
            return false;
        }
    }

    private string GetCacheKey(string token)
    {
        return $"{_options.CacheKeyPrefix}{TokenHashUtility.Hash(token)}";
    }
}
