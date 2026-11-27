namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Hashes and verifies passwords using a strong one-way algorithm.
/// </summary>
public interface IPasswordHasher
{
    /// <summary>
    /// Hashes a plaintext password using Argon2.
    /// </summary>
    /// <param name="password">The plaintext password.</param>
    /// <returns>The encoded password hash string.</returns>
    string HashPassword(string password);

    /// <summary>
    /// Verifies a plaintext password against a stored password hash.
    /// </summary>
    /// <param name="password">The plaintext password.</param>
    /// <param name="hash">The stored password hash.</param>
    /// <returns><see langword="true"/> if the password matches the hash; otherwise, <see langword="false"/>.</returns>
    bool VerifyPassword(string password, string hash);
}
