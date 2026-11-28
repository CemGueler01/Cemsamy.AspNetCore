namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Represents an issued JWT access and refresh token pair along with token identifiers and expiration timestamps.
/// </summary>
/// <param name="AccessToken">The signed JWT access token.</param>
/// <param name="RefreshToken">The signed JWT refresh token.</param>
/// <param name="AccessTokenId">The unique <c>jti</c> identifier of the access token.</param>
/// <param name="RefreshTokenId">The unique <c>jti</c> identifier of the refresh token.</param>
/// <param name="AccessTokenExpiresAtUtc">The UTC expiration timestamp of the access token.</param>
/// <param name="RefreshTokenExpiresAtUtc">The UTC expiration timestamp of the refresh token.</param>
public sealed record JwtTokenPair(
    string AccessToken,
    string RefreshToken,
    string AccessTokenId,
    string RefreshTokenId,
    DateTimeOffset AccessTokenExpiresAtUtc,
    DateTimeOffset RefreshTokenExpiresAtUtc);
