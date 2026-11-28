using System.Security.Claims;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Represents the outcome of validating a JWT access or refresh token.
/// </summary>
/// <param name="IsValid">Whether the token passed signature, issuer, audience, lifetime, algorithm, and type validation.</param>
/// <param name="UserId">The parsed user identifier from the <c>sub</c> claim when valid; otherwise, <see langword="null"/>.</param>
/// <param name="TokenId">The token's <c>jti</c> identifier when valid; otherwise, <see langword="null"/>.</param>
/// <param name="ExpiresAtUtc">The UTC expiration timestamp when valid; otherwise, <see langword="null"/>.</param>
/// <param name="Principal">The authenticated <see cref="ClaimsPrincipal"/> when valid; otherwise, <see langword="null"/>.</param>
/// <param name="FailureReason">A descriptive validation failure reason when invalid; otherwise, <see langword="null"/>.</param>
public sealed record JwtTokenValidationResult(
    bool IsValid,
    Guid? UserId,
    string? TokenId,
    DateTimeOffset? ExpiresAtUtc,
    ClaimsPrincipal? Principal,
    string? FailureReason)
{
    internal static JwtTokenValidationResult Failure(string reason) =>
        new(false, null, null, null, null, reason);
}
