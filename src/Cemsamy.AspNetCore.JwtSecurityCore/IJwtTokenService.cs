using System.Security.Claims;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Generates and validates JWT access and refresh tokens with explicit token types, key rotation support, and deterministic timing.
/// </summary>
public interface IJwtTokenService
{
    /// <summary>
    /// Generates a signed JWT access and refresh token pair for the specified user and single role.
    /// </summary>
    /// <param name="userId">The non-empty user identifier (<c>sub</c>).</param>
    /// <param name="email">The user's email address.</param>
    /// <param name="role">The user's role.</param>
    /// <param name="additionalClaims">Optional additional domain claims to include in the access token.</param>
    /// <returns>A <see cref="JwtTokenPair"/> containing the tokens, <c>jti</c> identifiers, and expiration timestamps.</returns>
    JwtTokenPair GenerateTokens(
        Guid userId,
        string email,
        string role,
        IEnumerable<Claim>? additionalClaims = null);

    /// <summary>
    /// Generates a signed JWT access and refresh token pair for the specified user and roles.
    /// </summary>
    /// <param name="userId">The non-empty user identifier (<c>sub</c>).</param>
    /// <param name="email">The user's email address.</param>
    /// <param name="roles">The user's roles.</param>
    /// <param name="additionalClaims">Optional additional domain claims to include in the access token.</param>
    /// <returns>A <see cref="JwtTokenPair"/> containing the tokens, <c>jti</c> identifiers, and expiration timestamps.</returns>
    JwtTokenPair GenerateTokens(
        Guid userId,
        string email,
        IEnumerable<string> roles,
        IEnumerable<Claim>? additionalClaims = null);

    /// <summary>
    /// Validates a JWT access token against configured issuer, audience, pinned algorithm, explicit <c>at+jwt</c> type, signing keys, and lifetime.
    /// </summary>
    /// <param name="token">The serialized JWT access token.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A <see cref="JwtTokenValidationResult"/> describing the validation outcome.</returns>
    Task<JwtTokenValidationResult> ValidateAccessTokenAsync(
        string token,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Validates a JWT refresh token against configured issuer, refresh audience, pinned algorithm, explicit <c>rt+jwt</c> type, refresh signing keys, and lifetime.
    /// </summary>
    /// <param name="refreshToken">The serialized JWT refresh token.</param>
    /// <param name="cancellationToken">A cancellation token.</param>
    /// <returns>A <see cref="JwtTokenValidationResult"/> describing the validation outcome.</returns>
    Task<JwtTokenValidationResult> ValidateRefreshTokenAsync(
        string refreshToken,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Computes a deterministic SHA-256 hash of a refresh token for persistence.
    /// </summary>
    /// <param name="refreshToken">The plaintext refresh token.</param>
    /// <returns>The Base64-encoded SHA-256 digest.</returns>
    string HashRefreshToken(string refreshToken);

    /// <summary>
    /// Verifies a plaintext refresh token against a previously persisted SHA-256 digest using constant-time comparison.
    /// </summary>
    /// <param name="refreshToken">The plaintext refresh token.</param>
    /// <param name="expectedHash">The expected Base64-encoded SHA-256 digest.</param>
    /// <returns><see langword="true"/> if the refresh token matches the expected digest; otherwise, <see langword="false"/>.</returns>
    bool VerifyRefreshTokenHash(string refreshToken, string expectedHash);
}
