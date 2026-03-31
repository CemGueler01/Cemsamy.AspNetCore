namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Hashes and verifies passwords using a strong one-way algorithm.
/// </summary>
public interface IPasswordHasher
{
    string HashPassword(string password);

    bool VerifyPassword(string password, string hash);
}
