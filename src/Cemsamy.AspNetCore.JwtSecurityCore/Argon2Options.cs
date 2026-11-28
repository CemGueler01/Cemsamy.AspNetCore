namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Configuration options for Argon2id password hashing and verification resource limits.
/// Defaults follow OWASP Password Storage Cheat Sheet recommendations (<c>m=19456</c>, <c>t=2</c>, <c>p=1</c>).
/// </summary>
public sealed class Argon2Options
{
    /// <summary>
    /// Default configuration section name for Argon2 settings.
    /// </summary>
    public const string SectionName = "Argon2";

    /// <summary>
    /// Gets or sets the memory cost in KiB used when hashing new passwords.
    /// Defaults to <c>19456</c> KiB (19 MiB).
    /// </summary>
    public int MemorySizeKiB { get; set; } = 19_456;

    /// <summary>
    /// Gets or sets the iteration (time) cost used when hashing new passwords.
    /// Defaults to <c>2</c>.
    /// </summary>
    public int Iterations { get; set; } = 2;

    /// <summary>
    /// Gets or sets the degree of parallelism (lanes/threads) used when hashing new passwords.
    /// Defaults to <c>1</c>.
    /// </summary>
    public int DegreeOfParallelism { get; set; } = 1;

    /// <summary>
    /// Gets or sets the cryptographically random salt length in bytes.
    /// Defaults to <c>16</c> bytes.
    /// </summary>
    public int SaltLengthBytes { get; set; } = 16;

    /// <summary>
    /// Gets or sets the derived hash output length in bytes.
    /// Defaults to <c>32</c> bytes.
    /// </summary>
    public int HashLengthBytes { get; set; } = 32;

    /// <summary>
    /// Gets or sets the maximum accepted password length in UTF-8 bytes.
    /// Defaults to <c>1024</c> bytes.
    /// </summary>
    public int MaxPasswordLengthBytes { get; set; } = 1024;

    /// <summary>
    /// Gets or sets the maximum number of concurrent Argon2 hashing or verification operations.
    /// Defaults to <c>Math.Clamp(Environment.ProcessorCount, 1, 8)</c>.
    /// </summary>
    public int MaxConcurrentOperations { get; set; } = Math.Clamp(Environment.ProcessorCount, 1, 8);

    /// <summary>
    /// Gets or sets the timeout when waiting to enter the concurrency gate.
    /// Defaults to <c>10</c> seconds.
    /// </summary>
    public TimeSpan ConcurrencyAcquireTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the maximum memory cost in KiB accepted when verifying an encoded PHC hash string.
    /// Prevents memory-amplification denial-of-service attacks. Defaults to <c>131072</c> KiB (128 MiB).
    /// </summary>
    public int MaxVerifyMemorySizeKiB { get; set; } = 131_072;

    /// <summary>
    /// Gets or sets the maximum iteration count accepted when verifying an encoded PHC hash string.
    /// Defaults to <c>10</c>.
    /// </summary>
    public int MaxVerifyIterations { get; set; } = 10;

    /// <summary>
    /// Gets or sets the maximum degree of parallelism accepted when verifying an encoded PHC hash string.
    /// Defaults to <c>8</c>.
    /// </summary>
    public int MaxVerifyDegreeOfParallelism { get; set; } = 8;

    /// <summary>
    /// Gets or sets a value indicating whether memory locking (<c>mlock</c>/<c>VirtualLock</c>) is strictly required.
    /// When <see langword="false"/> (the default), a lock failure gracefully falls back to zeroed pinned/unlocked memory.
    /// </summary>
    public bool RequireLockedMemory { get; set; }
}
