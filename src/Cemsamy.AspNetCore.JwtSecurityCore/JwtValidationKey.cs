namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Represents a symmetric signing key accepted during JWT signature validation for key rotation.
/// </summary>
public sealed class JwtValidationKey
{
    /// <summary>
    /// Gets or sets the optional key identifier (<c>kid</c>) associated with this key.
    /// </summary>
    public string? KeyId { get; set; }

    /// <summary>
    /// Gets or sets the symmetric secret key material.
    /// </summary>
    public string SecretKey { get; set; } = string.Empty;
}
