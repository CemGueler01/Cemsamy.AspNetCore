namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Stores revoked access or refresh tokens until they naturally expire.
/// </summary>
public interface ITokenBlacklistService
{
    Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default);

    Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default);
}
