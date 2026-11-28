namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Hashes and verifies passwords using Argon2id with bounded concurrency and constant-time verification.
/// </summary>
public interface IPasswordHasher
{
    /// <summary>
    /// Hashes a plaintext password using Argon2id.
    /// </summary>
    /// <param name="password">The plaintext password. Whitespace characters are permitted per NIST SP 800-63B; empty strings are rejected.</param>
    /// <returns>The PHC-formatted Argon2id password hash string.</returns>
    string HashPassword(string password);

    /// <summary>
    /// Verifies a plaintext password against a stored PHC-formatted Argon2id password hash.
    /// </summary>
    /// <param name="password">The plaintext password.</param>
    /// <param name="hash">The stored PHC-formatted password hash.</param>
    /// <returns>
    /// A <see cref="PasswordVerificationResult"/> indicating whether verification failed, succeeded, or succeeded with rehash recommended.
    /// Never throws on malformed, unsupported, or oversized PHC hash inputs.
    /// </returns>
    PasswordVerificationResult VerifyPassword(string password, string hash);

    /// <summary>
    /// Asynchronously hashes a plaintext password using Argon2id.
    /// </summary>
    /// <param name="password">The plaintext password. Whitespace characters are permitted per NIST SP 800-63B; empty strings are rejected.</param>
    /// <param name="cancellationToken">A cancellation token to cancel waiting for concurrency capacity.</param>
    /// <returns>The PHC-formatted Argon2id password hash string.</returns>
    Task<string> HashPasswordAsync(string password, CancellationToken cancellationToken = default);

    /// <summary>
    /// Asynchronously verifies a plaintext password against a stored PHC-formatted Argon2id password hash.
    /// </summary>
    /// <param name="password">The plaintext password.</param>
    /// <param name="hash">The stored PHC-formatted password hash.</param>
    /// <param name="cancellationToken">A cancellation token to cancel waiting for concurrency capacity.</param>
    /// <returns>
    /// A <see cref="PasswordVerificationResult"/> indicating whether verification failed, succeeded, or succeeded with rehash recommended.
    /// Never throws on malformed, unsupported, or oversized PHC hash inputs.
    /// </returns>
    Task<PasswordVerificationResult> VerifyPasswordAsync(string password, string hash, CancellationToken cancellationToken = default);
}
