using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Validates <see cref="Argon2Options"/> against OWASP Password Storage Cheat Sheet minimums and safe resource bounds.
/// </summary>
public sealed class Argon2OptionsValidator : IValidateOptions<Argon2Options>
{
    private const int OwaspMinMemorySizeKiB = 19_456;
    private const int OwaspMinIterations = 2;
    private const int OwaspMinSaltLengthBytes = 16;
    private const int MinHashLengthBytes = 16;
    private const int MaxHashLengthBytes = 128;

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, Argon2Options options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var failures = new List<string>();

        if (options.MemorySizeKiB < OwaspMinMemorySizeKiB)
        {
            failures.Add(
                $"Argon2:MemorySizeKiB ({options.MemorySizeKiB} KiB) must be at least {OwaspMinMemorySizeKiB} KiB per OWASP recommendations.");
        }

        if (options.Iterations < OwaspMinIterations)
        {
            failures.Add(
                $"Argon2:Iterations ({options.Iterations}) must be at least {OwaspMinIterations} per OWASP recommendations.");
        }

        if (options.DegreeOfParallelism < 1)
        {
            failures.Add("Argon2:DegreeOfParallelism must be at least 1.");
        }
        else if (options.MemorySizeKiB < 8 * options.DegreeOfParallelism)
        {
            failures.Add(
                $"Argon2:MemorySizeKiB ({options.MemorySizeKiB}) must be at least 8 * DegreeOfParallelism ({8 * options.DegreeOfParallelism}).");
        }

        if (options.SaltLengthBytes < OwaspMinSaltLengthBytes)
        {
            failures.Add(
                $"Argon2:SaltLengthBytes ({options.SaltLengthBytes}) must be at least {OwaspMinSaltLengthBytes} bytes.");
        }

        if (options.HashLengthBytes is < MinHashLengthBytes or > MaxHashLengthBytes)
        {
            failures.Add(
                $"Argon2:HashLengthBytes ({options.HashLengthBytes}) must be between {MinHashLengthBytes} and {MaxHashLengthBytes} bytes.");
        }

        if (options.MaxPasswordLengthBytes < 64)
        {
            failures.Add("Argon2:MaxPasswordLengthBytes must be at least 64 bytes.");
        }

        if (options.MaxConcurrentOperations < 1)
        {
            failures.Add("Argon2:MaxConcurrentOperations must be at least 1.");
        }

        if (options.ConcurrencyAcquireTimeout <= TimeSpan.Zero)
        {
            failures.Add("Argon2:ConcurrencyAcquireTimeout must be greater than TimeSpan.Zero.");
        }

        if (options.MaxVerifyMemorySizeKiB < options.MemorySizeKiB)
        {
            failures.Add(
                $"Argon2:MaxVerifyMemorySizeKiB ({options.MaxVerifyMemorySizeKiB}) must be >= Argon2:MemorySizeKiB ({options.MemorySizeKiB}).");
        }

        if (options.MaxVerifyIterations < options.Iterations)
        {
            failures.Add(
                $"Argon2:MaxVerifyIterations ({options.MaxVerifyIterations}) must be >= Argon2:Iterations ({options.Iterations}).");
        }

        if (options.MaxVerifyDegreeOfParallelism < options.DegreeOfParallelism)
        {
            failures.Add(
                $"Argon2:MaxVerifyDegreeOfParallelism ({options.MaxVerifyDegreeOfParallelism}) must be >= Argon2:DegreeOfParallelism ({options.DegreeOfParallelism}).");
        }

        return failures.Count > 0
            ? ValidateOptionsResult.Fail(failures)
            : ValidateOptionsResult.Success;
    }
}
