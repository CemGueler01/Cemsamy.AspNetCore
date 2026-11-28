using System.Buffers.Binary;
using StackExchange.Redis;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Default <see cref="ITokenRevocationRedisStore"/> implementation backed by <see cref="IDatabase"/>
/// storing 8-byte UTC expiration timestamps with atomic monotonic TTL extension.
/// </summary>
public sealed class StackExchangeRedisRevocationStore : ITokenRevocationRedisStore
{
    private const string MonotonicSetScript = """
        local newTtl = tonumber(ARGV[2])
        local newExpires = tonumber(ARGV[3])
        local existing = redis.call('GET', KEYS[1])
        if existing and #existing == 8 then
            local b1, b2, b3, b4, b5, b6, b7, b8 = string.byte(existing, 1, 8)
            local existingMs = ((((((b1 * 256 + b2) * 256 + b3) * 256 + b4) * 256 + b5) * 256 + b6) * 256 + b7) * 256 + b8
            local currentPttl = redis.call('PTTL', KEYS[1])
            if existingMs >= newExpires then
                if currentPttl < newTtl then
                    redis.call('PEXPIRE', KEYS[1], newTtl)
                end
                return 0
            end
            if currentPttl > newTtl then
                newTtl = currentPttl
            end
        end
        redis.call('SET', KEYS[1], ARGV[1], 'PX', newTtl)
        return 1
        """;

    private readonly IDatabase _database;

    /// <summary>
    /// Initializes a new instance of the <see cref="StackExchangeRedisRevocationStore"/> class
    /// using the specified Redis database.
    /// </summary>
    /// <param name="database">The StackExchange.Redis database instance.</param>
    public StackExchangeRedisRevocationStore(IDatabase database)
    {
        _database = database ?? throw new ArgumentNullException(nameof(database));
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="StackExchangeRedisRevocationStore"/> class
    /// from an <see cref="IConnectionMultiplexer"/>.
    /// </summary>
    /// <param name="connectionMultiplexer">The Redis connection multiplexer.</param>
    public StackExchangeRedisRevocationStore(IConnectionMultiplexer connectionMultiplexer)
    {
        ArgumentNullException.ThrowIfNull(connectionMultiplexer);
        _database = connectionMultiplexer.GetDatabase();
    }

    /// <inheritdoc />
    public async Task SetRevocationAsync(
        string key,
        long expiresAtUnixMilliseconds,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        if (ttl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "TTL must be greater than zero.");
        }

        cancellationToken.ThrowIfCancellationRequested();

        var ttlMs = Math.Max(1L, (long)Math.Ceiling(ttl.TotalMilliseconds));
        var payload = new byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(payload, expiresAtUnixMilliseconds);

        await _database.ScriptEvaluateAsync(
            MonotonicSetScript,
            [(RedisKey)key],
            [(RedisValue)payload, ttlMs, expiresAtUnixMilliseconds])
            .WaitAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<TokenRevocationLookupResult> TryGetRevocationAsync(
        string key,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        cancellationToken.ThrowIfCancellationRequested();

        var value = await _database.StringGetAsync((RedisKey)key)
            .WaitAsync(cancellationToken)
            .ConfigureAwait(false);

        if (value.IsNull)
        {
            return new TokenRevocationLookupResult(false, 0);
        }

        byte[]? bytes = value;
        if (bytes is { Length: sizeof(long) })
        {
            var expiresAtUnixMs = BinaryPrimitives.ReadInt64BigEndian(bytes);
            return new TokenRevocationLookupResult(true, expiresAtUnixMs);
        }

        return new TokenRevocationLookupResult(true, 0);
    }
}
