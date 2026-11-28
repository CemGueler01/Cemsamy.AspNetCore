using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Validates <see cref="JwtSecurityOptions"/> at startup to reject missing, weak, placeholder, or misconfigured JWT settings.
/// </summary>
public sealed class JwtSecurityOptionsValidator : IValidateOptions<JwtSecurityOptions>
{
    private const int MinDistinctSecretCharacters = 8;
    private const int MaxAccessTokenExpirationMinutes = 1440;
    private const int MaxRefreshTokenExpirationDays = 365;
    private static readonly TimeSpan MaxClockSkew = TimeSpan.FromMinutes(5);

    private static readonly string[] ForbiddenSecretTokens =
    [
        "your_key_here",
        "your_super_long_secret",
        "secret_key_here",
        "changeme",
        "change_me",
        "replace_me",
        "replaceme",
        "default_secret",
        "placeholder"
    ];

    private static readonly string[] ForbiddenIdentityTokens =
    [
        "yourapplication",
        "yourapplicationclient",
        "your-application",
        "your-app",
        "changeme",
        "placeholder"
    ];

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, JwtSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var failures = new List<string>();

        if (!TryGetRequiredKeyBytes(options.SigningAlgorithm, out var requiredKeyBytes))
        {
            failures.Add(
                $"Jwt:SigningAlgorithm '{options.SigningAlgorithm}' is not supported. Supported algorithms are HS256, HS384, and HS512.");
            requiredKeyBytes = 32;
        }

        ValidateSecretKey("Jwt:SecretKey", options.SecretKey, requiredKeyBytes, failures);

        if (!string.IsNullOrEmpty(options.RefreshTokenSecretKey))
        {
            ValidateSecretKey("Jwt:RefreshTokenSecretKey", options.RefreshTokenSecretKey, requiredKeyBytes, failures);

            if (!string.IsNullOrEmpty(options.SecretKey) &&
                FixedTimeStringEquals(options.SecretKey, options.RefreshTokenSecretKey))
            {
                failures.Add("Jwt:RefreshTokenSecretKey must differ from Jwt:SecretKey.");
            }
        }

        for (var i = 0; i < options.PreviousSigningKeys.Count; i++)
        {
            var previousKey = options.PreviousSigningKeys[i];
            if (previousKey is null)
            {
                failures.Add($"Jwt:PreviousSigningKeys[{i}] must not be null.");
                continue;
            }

            ValidateSecretKey($"Jwt:PreviousSigningKeys[{i}].SecretKey", previousKey.SecretKey, requiredKeyBytes, failures);
        }

        ValidateNonPlaceholderIdentity("Jwt:Issuer", options.Issuer, failures);
        ValidateNonPlaceholderIdentity("Jwt:Audience", options.Audience, failures);

        if (!string.IsNullOrWhiteSpace(options.RefreshTokenAudience) &&
            string.Equals(options.RefreshTokenAudience.Trim(), options.Audience.Trim(), StringComparison.Ordinal))
        {
            failures.Add("Jwt:RefreshTokenAudience must differ from Jwt:Audience.");
        }

        if (options.AccessTokenExpirationMinutes is < 1 or > MaxAccessTokenExpirationMinutes)
        {
            failures.Add(
                $"Jwt:AccessTokenExpirationMinutes ({options.AccessTokenExpirationMinutes}) must be between 1 and {MaxAccessTokenExpirationMinutes}.");
        }

        if (options.RefreshTokenExpirationDays is < 1 or > MaxRefreshTokenExpirationDays)
        {
            failures.Add(
                $"Jwt:RefreshTokenExpirationDays ({options.RefreshTokenExpirationDays}) must be between 1 and {MaxRefreshTokenExpirationDays}.");
        }

        if (options.ClockSkew < TimeSpan.Zero || options.ClockSkew > MaxClockSkew)
        {
            failures.Add(
                $"Jwt:ClockSkew ({options.ClockSkew}) must be between TimeSpan.Zero and {MaxClockSkew}.");
        }

        if (string.IsNullOrWhiteSpace(options.AuthenticationScheme))
        {
            failures.Add("Jwt:AuthenticationScheme must not be null or whitespace.");
        }

        return failures.Count > 0
            ? ValidateOptionsResult.Fail(failures)
            : ValidateOptionsResult.Success;
    }

    internal static bool TryGetRequiredKeyBytes(string? algorithm, out int requiredBytes)
    {
        switch (algorithm)
        {
            case SecurityAlgorithms.HmacSha256:
                requiredBytes = 32;
                return true;
            case SecurityAlgorithms.HmacSha384:
                requiredBytes = 48;
                return true;
            case SecurityAlgorithms.HmacSha512:
                requiredBytes = 64;
                return true;
            default:
                requiredBytes = 0;
                return false;
        }
    }

    private static void ValidateSecretKey(string settingName, string? secretKey, int requiredKeyBytes, List<string> failures)
    {
        if (string.IsNullOrWhiteSpace(secretKey))
        {
            failures.Add($"{settingName} is required and must not be empty or whitespace.");
            return;
        }

        var byteCount = Encoding.UTF8.GetByteCount(secretKey);
        if (byteCount < requiredKeyBytes)
        {
            failures.Add(
                $"{settingName} must be at least {requiredKeyBytes} UTF-8 bytes long (currently {byteCount} bytes).");
        }

        var normalized = secretKey.Trim().ToLowerInvariant();
        foreach (var token in ForbiddenSecretTokens)
        {
            if (normalized.Contains(token, StringComparison.Ordinal))
            {
                failures.Add($"{settingName} must not contain placeholder text.");
                return;
            }
        }

        if (HasLowEntropy(secretKey))
        {
            failures.Add($"{settingName} has insufficient entropy (at least {MinDistinctSecretCharacters} distinct characters are required).");
        }
    }

    private static void ValidateNonPlaceholderIdentity(string settingName, string? value, List<string> failures)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            failures.Add($"{settingName} is required and must not be empty or whitespace.");
            return;
        }

        var normalized = value.Trim().ToLowerInvariant();
        foreach (var token in ForbiddenIdentityTokens)
        {
            if (string.Equals(normalized, token, StringComparison.Ordinal))
            {
                failures.Add($"{settingName} must not use a default placeholder value.");
                return;
            }
        }
    }

    private static bool HasLowEntropy(string value)
    {
        var distinct = new HashSet<char>();
        foreach (var ch in value)
        {
            distinct.Add(ch);
            if (distinct.Count >= MinDistinctSecretCharacters)
            {
                return false;
            }
        }

        return true;
    }

    private static bool FixedTimeStringEquals(string left, string right)
    {
        var leftBytes = Encoding.UTF8.GetBytes(left);
        var rightBytes = Encoding.UTF8.GetBytes(right);
        return leftBytes.Length == rightBytes.Length &&
               CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
    }
}
