using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Redis-backed token revocation store for distributed environments.
/// </summary>
public sealed class RedisTokenBlacklistService : ITokenBlacklistService
{
    private readonly IDistributedCache _cache;
    private readonly ILogger<RedisTokenBlacklistService> _logger;
    private readonly TokenRevocationOptions _options;

    public RedisTokenBlacklistService(
        IDistributedCache cache,
        IOptions<TokenRevocationOptions> options,
        ILogger<RedisTokenBlacklistService> logger)
    {
        _cache = cache;
        _logger = logger;
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
    }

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
            _logger.LogDebug("Token blacklisted in Redis for {Expiry}", expiry);
        }
        catch (Exception exception)
        {
            _logger.LogError(exception, "Failed to write token revocation entry to Redis.");
            throw;
        }
    }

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
            _logger.LogError(exception, "Failed to read token revocation entry from Redis.");
            return false;
        }
    }

    private string GetCacheKey(string token)
    {
        return $"{_options.CacheKeyPrefix}{TokenHashUtility.Hash(token)}";
    }
}
