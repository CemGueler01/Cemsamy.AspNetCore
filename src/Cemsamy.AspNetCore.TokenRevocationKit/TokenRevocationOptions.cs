namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Configuration for the token revocation module.
/// </summary>
public sealed class TokenRevocationOptions
{
    public const string SectionName = "TokenRevocation";

    public TokenRevocationProvider Provider { get; set; } = TokenRevocationProvider.InMemory;

    public string? RedisConnectionString { get; set; }

    public string RedisInstanceName { get; set; } = "token-revocation:";

    public string CacheKeyPrefix { get; set; } = "token-revocation:blacklist:";
}
