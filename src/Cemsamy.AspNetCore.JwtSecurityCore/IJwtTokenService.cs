namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Generates and validates JWT access and refresh tokens.
/// </summary>
public interface IJwtTokenService
{
    (string AccessToken, string RefreshToken) GenerateTokens(Guid userId, string email, string role);

    Guid? ValidateToken(string token);

    string HashRefreshToken(string refreshToken);

    Guid? ExtractUserIdFromRefreshToken(string refreshToken);
}
