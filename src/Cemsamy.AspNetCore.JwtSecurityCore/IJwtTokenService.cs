namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Generates and validates JWT access and refresh tokens.
/// </summary>
public interface IJwtTokenService
{
    /// <summary>
    /// Generates a JWT access token and refresh token pair for the specified user.
    /// </summary>
    /// <param name="userId">The unique user identifier.</param>
    /// <param name="email">The user's email address.</param>
    /// <param name="role">The user's role.</param>
    /// <returns>A tuple containing the access token and refresh token.</returns>
    (string AccessToken, string RefreshToken) GenerateTokens(Guid userId, string email, string role);

    /// <summary>
    /// Validates an access token and returns the user identifier if valid.
    /// </summary>
    /// <param name="token">The JWT access token.</param>
    /// <returns>The user identifier if the token is valid; otherwise, <see langword="null"/>.</returns>
    Guid? ValidateToken(string token);

    /// <summary>
    /// Computes a deterministic SHA-256 hash of a refresh token for storage.
    /// </summary>
    /// <param name="refreshToken">The plaintext refresh token.</param>
    /// <returns>The Base64-encoded SHA-256 digest.</returns>
    string HashRefreshToken(string refreshToken);

    /// <summary>
    /// Extracts the user identifier from a refresh token.
    /// </summary>
    /// <param name="refreshToken">The JWT refresh token.</param>
    /// <returns>The user identifier if extraction succeeds; otherwise, <see langword="null"/>.</returns>
    Guid? ExtractUserIdFromRefreshToken(string refreshToken);
}
