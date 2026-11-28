using System.Text;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Validates <see cref="TokenRevocationOptions"/> at application startup and on options reload.
/// </summary>
public sealed class TokenRevocationOptionsValidator : IValidateOptions<TokenRevocationOptions>
{
    private const int MinimumHmacKeyBytes = 16;
    private const int MaximumKeyPrefixLength = 256;

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, TokenRevocationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var errors = new List<string>();

        if (!Enum.IsDefined(options.Provider))
        {
            errors.Add($"Invalid TokenRevocation:Provider value '{options.Provider}'.");
        }

        if (!Enum.IsDefined(options.FailureMode))
        {
            errors.Add($"Invalid TokenRevocation:FailureMode value '{options.FailureMode}'.");
        }

        ValidateKeyPrefix(options.KeyPrefix, errors);
        ValidateHashKey(options.HashKey, errors);

        if (options.Provider is TokenRevocationProvider.Redis or TokenRevocationProvider.Hybrid &&
            !options.UseExistingConnectionMultiplexer &&
            string.IsNullOrWhiteSpace(options.RedisConnectionString))
        {
            errors.Add(
                "TokenRevocation:RedisConnectionString is required when Provider is Redis or Hybrid and UseExistingConnectionMultiplexer is false.");
        }

        if (options.MaxInMemoryEntries <= 0)
        {
            errors.Add("TokenRevocation:MaxInMemoryEntries must be greater than zero.");
        }

        if (options.InMemoryCleanupInterval <= TimeSpan.Zero)
        {
            errors.Add("TokenRevocation:InMemoryCleanupInterval must be greater than TimeSpan.Zero.");
        }

        if (options.MaxEntryTtl <= TimeSpan.Zero)
        {
            errors.Add("TokenRevocation:MaxEntryTtl must be greater than TimeSpan.Zero.");
        }

        if (options.ClockSkewBuffer < TimeSpan.Zero || options.ClockSkewBuffer > TimeSpan.FromHours(1))
        {
            errors.Add("TokenRevocation:ClockSkewBuffer must be between TimeSpan.Zero and 1 hour.");
        }

        if (options.HybridL1MaxTtl <= TimeSpan.Zero)
        {
            errors.Add("TokenRevocation:HybridL1MaxTtl must be greater than TimeSpan.Zero.");
        }

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }

    private static void ValidateKeyPrefix(string? keyPrefix, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(keyPrefix))
        {
            errors.Add("TokenRevocation:KeyPrefix must not be null or whitespace.");
            return;
        }

        if (keyPrefix.Length > MaximumKeyPrefixLength)
        {
            errors.Add($"TokenRevocation:KeyPrefix must not exceed {MaximumKeyPrefixLength} characters.");
        }

        foreach (var ch in keyPrefix)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                errors.Add("TokenRevocation:KeyPrefix must not contain whitespace or control characters.");
                break;
            }
        }
    }

    private static void ValidateHashKey(string? hashKey, List<string> errors)
    {
        if (hashKey is null)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(hashKey))
        {
            errors.Add("TokenRevocation:HashKey must be null (for unkeyed SHA-256) or a non-whitespace secret.");
            return;
        }

        if (Encoding.UTF8.GetByteCount(hashKey) < MinimumHmacKeyBytes)
        {
            errors.Add($"TokenRevocation:HashKey must be at least {MinimumHmacKeyBytes} UTF-8 bytes when specified.");
        }
    }
}
