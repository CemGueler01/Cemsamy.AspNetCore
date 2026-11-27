namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Stores revoked access or refresh tokens until they naturally expire.
/// </summary>
public interface ITokenBlacklistService
{
    /// <summary>
    /// Adds a token to the revocation blacklist for the specified duration.
    /// </summary>
    /// <param name="token">The token to revoke.</param>
    /// <param name="expiry">The duration until the revocation entry expires.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default);

    /// <summary>
    /// Checks whether a token is currently present on the revocation blacklist.
    /// </summary>
    /// <param name="token">The token to check.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns><see langword="true"/> if the token is blacklisted; otherwise, <see langword="false"/>.</returns>
    Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default);
}
