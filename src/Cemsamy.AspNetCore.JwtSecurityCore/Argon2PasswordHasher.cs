using Isopoh.Cryptography.Argon2;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Password hasher based on Argon2id.
/// </summary>
public sealed class Argon2PasswordHasher : IPasswordHasher
{
    /// <inheritdoc />
    public string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        return Argon2.Hash(password);
    }

    /// <inheritdoc />
    public bool VerifyPassword(string password, string hash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        ArgumentException.ThrowIfNullOrWhiteSpace(hash);
        return Argon2.Verify(hash, password);
    }
}
