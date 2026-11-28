namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Represents the outcome of verifying a plaintext password against a stored password hash.
/// </summary>
public enum PasswordVerificationResult
{
    /// <summary>
    /// Password verification failed because the password did not match, the hash was malformed, or safety bounds were exceeded.
    /// </summary>
    Failed = 0,

    /// <summary>
    /// Password verification succeeded and the stored hash matches current hashing parameters.
    /// </summary>
    Success = 1,

    /// <summary>
    /// Password verification succeeded, but the stored hash uses outdated parameters and should be re-hashed.
    /// </summary>
    SuccessRehashNeeded = 2
}
