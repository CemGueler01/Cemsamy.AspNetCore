namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Stores revoked access or refresh tokens (or token identifiers such as <c>jti</c>) until they naturally expire.
/// </summary>
public interface ITokenBlacklistService
{
    /// <summary>
    /// Adds a token to the revocation blacklist for the specified relative duration.
    /// </summary>
    /// <param name="token">The token or token identifier (for example, <c>jti</c>) to revoke.</param>
    /// <param name="expiry">The duration until the revocation entry expires. Must be greater than zero.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken cancellationToken = default);

    /// <summary>
    /// Adds a token to the revocation blacklist until its UTC expiration timestamp.
    /// Already-expired timestamps are safely ignored without error.
    /// </summary>
    /// <param name="token">The token or token identifier (for example, <c>jti</c>) to revoke.</param>
    /// <param name="expiresAt">The token expiration timestamp.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task BlacklistTokenAsync(string token, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Checks whether a token or token identifier is currently present on the revocation blacklist.
    /// </summary>
    /// <param name="token">The token or token identifier to check.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns><see langword="true"/> if the token is blacklisted; otherwise, <see langword="false"/>.</returns>
    Task<bool> IsBlacklistedAsync(string token, CancellationToken cancellationToken = default);
}
