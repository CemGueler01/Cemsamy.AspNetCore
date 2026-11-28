using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Isopoh.Cryptography.SecureArray;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.JwtSecurityCore;

/// <summary>
/// Singleton Argon2id password hasher with bounded concurrency, strict PHC pre-validation,
/// constant-time verification, and explicit memory zeroization.
/// </summary>
public sealed partial class Argon2PasswordHasher : IPasswordHasher, IDisposable
{
    private const int MaxPhcStringLength = 512;
    private const int MinSaltBytes = 8;
    private const int MaxSaltBytes = 64;
    private const int MinHashBytes = 4;
    private const int MaxHashBytes = 128;

    private static readonly SecureArrayCall UnlockedZeroingCall = new(
        SecureArray.DefaultCall.ZeroMemory,
        static (_, _) => null!,
        static (_, _) => { },
        SecureArray.DefaultCall.Os);

    private readonly Argon2Options _options;
    private readonly ILogger<Argon2PasswordHasher>? _logger;
    private readonly SemaphoreSlim _concurrencyGate;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="Argon2PasswordHasher"/> class.
    /// </summary>
    /// <param name="options">The Argon2 configuration options.</param>
    /// <param name="logger">An optional logger for diagnostics.</param>
    public Argon2PasswordHasher(IOptions<Argon2Options> options, ILogger<Argon2PasswordHasher>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger;

        var maxConcurrency = Math.Max(1, _options.MaxConcurrentOperations);
        _concurrencyGate = new SemaphoreSlim(maxConcurrency, maxConcurrency);
    }

    /// <inheritdoc />
    public string HashPassword(string password)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ValidatePasswordForHashing(password);

        if (!_concurrencyGate.Wait(_options.ConcurrencyAcquireTimeout))
        {
            throw new TimeoutException("Timed out waiting for an Argon2 hashing concurrency slot.");
        }

        try
        {
            return HashPasswordCore(password);
        }
        finally
        {
            _concurrencyGate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<string> HashPasswordAsync(string password, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ValidatePasswordForHashing(password);
        cancellationToken.ThrowIfCancellationRequested();

        if (!await _concurrencyGate.WaitAsync(_options.ConcurrencyAcquireTimeout, cancellationToken).ConfigureAwait(false))
        {
            throw new TimeoutException("Timed out waiting for an Argon2 hashing concurrency slot.");
        }

        try
        {
            return await Task.Run(() => HashPasswordCore(password), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _concurrencyGate.Release();
        }
    }

    /// <inheritdoc />
    public PasswordVerificationResult VerifyPassword(string password, string hash)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!TryPreValidateVerificationInput(password, hash, out var parsed))
        {
            return PasswordVerificationResult.Failed;
        }

        try
        {
            if (!_concurrencyGate.Wait(_options.ConcurrencyAcquireTimeout))
            {
                ZeroParsed(parsed);
                throw new TimeoutException("Timed out waiting for an Argon2 verification concurrency slot.");
            }

            try
            {
                return VerifyPasswordCore(password, parsed);
            }
            finally
            {
                _concurrencyGate.Release();
            }
        }
        catch (TimeoutException)
        {
            throw;
        }
        catch (LockFailException) when (_options.RequireLockedMemory)
        {
            throw;
        }
        catch (ArgumentException ex)
        {
            if (_logger is not null)
            {
                LogVerificationError(_logger, ex);
            }

            return PasswordVerificationResult.Failed;
        }
    }

    /// <inheritdoc />
    public async Task<PasswordVerificationResult> VerifyPasswordAsync(
        string password,
        string hash,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        if (!TryPreValidateVerificationInput(password, hash, out var parsed))
        {
            return PasswordVerificationResult.Failed;
        }

        if (!await _concurrencyGate.WaitAsync(_options.ConcurrencyAcquireTimeout, cancellationToken).ConfigureAwait(false))
        {
            ZeroParsed(parsed);
            throw new TimeoutException("Timed out waiting for an Argon2 verification concurrency slot.");
        }

        try
        {
            return await Task.Run(() => VerifyPasswordCore(password, parsed), cancellationToken).ConfigureAwait(false);
        }
        catch (LockFailException) when (_options.RequireLockedMemory)
        {
            throw;
        }
        catch (ArgumentException ex)
        {
            if (_logger is not null)
            {
                LogVerificationError(_logger, ex);
            }

            return PasswordVerificationResult.Failed;
        }
        finally
        {
            ZeroParsed(parsed);
            _concurrencyGate.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _concurrencyGate.Dispose();
        }
    }

    private void ValidatePasswordForHashing(string password)
    {
        // Per NIST SP 800-63B, whitespace characters are valid in passwords; only null/empty is rejected.
        ArgumentException.ThrowIfNullOrEmpty(password);

        var byteCount = Encoding.UTF8.GetByteCount(password);
        if (byteCount > _options.MaxPasswordLengthBytes)
        {
            throw new ArgumentException(
                $"Password length ({byteCount} UTF-8 bytes) exceeds the configured maximum of {_options.MaxPasswordLengthBytes} bytes.",
                nameof(password));
        }
    }

    private bool TryPreValidateVerificationInput(string? password, string? hash, out ParsedPhcHash parsed)
    {
        parsed = default;

        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(hash))
        {
            return false;
        }

        if (Encoding.UTF8.GetByteCount(password) > _options.MaxPasswordLengthBytes)
        {
            return false;
        }

        return TryParsePhcHash(hash, out parsed);
    }

    private string HashPasswordCore(string password)
    {
        var byteCount = Encoding.UTF8.GetByteCount(password);
        var passwordBytes = new byte[byteCount];
        Encoding.UTF8.GetBytes(password, passwordBytes);
        var salt = RandomNumberGenerator.GetBytes(_options.SaltLengthBytes);

        try
        {
            var config = new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                MemoryCost = _options.MemorySizeKiB,
                TimeCost = _options.Iterations,
                Lanes = _options.DegreeOfParallelism,
                Threads = _options.DegreeOfParallelism,
                HashLength = _options.HashLengthBytes,
                Salt = salt,
                Password = passwordBytes,
                ClearPassword = false,
                SecureArrayCall = _options.RequireLockedMemory
                    ? SecureArray.DefaultCall
                    : SecureArray.DefaultCall
            };

            using var hashResult = ComputeArgon2Hash(config);
            return config.EncodeString(hashResult.Buffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    private PasswordVerificationResult VerifyPasswordCore(string password, ParsedPhcHash parsed)
    {
        var byteCount = Encoding.UTF8.GetByteCount(password);
        var passwordBytes = new byte[byteCount];
        Encoding.UTF8.GetBytes(password, passwordBytes);

        try
        {
            var config = new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                MemoryCost = parsed.MemorySizeKiB,
                TimeCost = parsed.Iterations,
                Lanes = parsed.DegreeOfParallelism,
                Threads = parsed.DegreeOfParallelism,
                HashLength = parsed.ExpectedHash.Length,
                Salt = parsed.Salt,
                Password = passwordBytes,
                ClearPassword = false,
                SecureArrayCall = SecureArray.DefaultCall
            };

            using var computedHash = ComputeArgon2Hash(config);
            var isMatch = CryptographicOperations.FixedTimeEquals(computedHash.Buffer, parsed.ExpectedHash);
            if (!isMatch)
            {
                return PasswordVerificationResult.Failed;
            }

            var rehashNeeded =
                parsed.MemorySizeKiB != _options.MemorySizeKiB ||
                parsed.Iterations != _options.Iterations ||
                parsed.DegreeOfParallelism != _options.DegreeOfParallelism ||
                parsed.ExpectedHash.Length != _options.HashLengthBytes ||
                parsed.Salt.Length != _options.SaltLengthBytes;

            return rehashNeeded
                ? PasswordVerificationResult.SuccessRehashNeeded
                : PasswordVerificationResult.Success;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            ZeroParsed(parsed);
        }
    }

    private SecureArray<byte> ComputeArgon2Hash(Argon2Config config)
    {
        try
        {
            using var argon2 = new Argon2(config);
            return argon2.Hash();
        }
        catch (LockFailException ex) when (!_options.RequireLockedMemory)
        {
            if (_logger is not null)
            {
                LogMemoryLockFallback(_logger, ex);
            }

            config.SecureArrayCall = UnlockedZeroingCall;
            using var argon2Fallback = new Argon2(config);
            return argon2Fallback.Hash();
        }
    }

    private bool TryParsePhcHash(string hash, out ParsedPhcHash parsed)
    {
        parsed = default;

        if (hash.Length > MaxPhcStringLength)
        {
            return false;
        }

        var parts = hash.Split('$');
        if (parts.Length != 6 || parts[0].Length != 0)
        {
            return false;
        }

        if (!string.Equals(parts[1], "argon2id", StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.Equals(parts[2], "v=19", StringComparison.Ordinal))
        {
            return false;
        }

        if (!TryParseParameters(parts[3], out var memoryKiB, out var iterations, out var parallelism))
        {
            return false;
        }

        if (!TryDecodePhcBase64(parts[4], MinSaltBytes, MaxSaltBytes, out var salt))
        {
            return false;
        }

        if (!TryDecodePhcBase64(parts[5], MinHashBytes, MaxHashBytes, out var expectedHash))
        {
            CryptographicOperations.ZeroMemory(salt);
            return false;
        }

        parsed = new ParsedPhcHash(memoryKiB, iterations, parallelism, salt, expectedHash);
        return true;
    }

    private bool TryParseParameters(string paramSegment, out int memoryKiB, out int iterations, out int parallelism)
    {
        memoryKiB = 0;
        iterations = 0;
        parallelism = 0;

        var segments = paramSegment.Split(',');
        if (segments.Length != 3)
        {
            return false;
        }

        var hasM = false;
        var hasT = false;
        var hasP = false;

        foreach (var segment in segments)
        {
            if (segment.StartsWith("m=", StringComparison.Ordinal) && !hasM)
            {
                if (!int.TryParse(segment.AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out memoryKiB))
                {
                    return false;
                }

                hasM = true;
            }
            else if (segment.StartsWith("t=", StringComparison.Ordinal) && !hasT)
            {
                if (!int.TryParse(segment.AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out iterations))
                {
                    return false;
                }

                hasT = true;
            }
            else if (segment.StartsWith("p=", StringComparison.Ordinal) && !hasP)
            {
                if (!int.TryParse(segment.AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out parallelism))
                {
                    return false;
                }

                hasP = true;
            }
            else
            {
                return false;
            }
        }

        if (!hasM || !hasT || !hasP)
        {
            return false;
        }

        if (iterations < 1 || iterations > _options.MaxVerifyIterations)
        {
            return false;
        }

        if (parallelism < 1 || parallelism > _options.MaxVerifyDegreeOfParallelism)
        {
            return false;
        }

        if (memoryKiB < 8 || memoryKiB > _options.MaxVerifyMemorySizeKiB)
        {
            return false;
        }

        // Argon2 specification requires at least 8 memory blocks per lane.
        if (memoryKiB < 8L * parallelism)
        {
            return false;
        }

        return true;
    }

    private static bool TryDecodePhcBase64(string segment, int minBytes, int maxBytes, out byte[] decoded)
    {
        decoded = [];

        if (string.IsNullOrEmpty(segment))
        {
            return false;
        }

        foreach (var ch in segment)
        {
            if (char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        var remainder = segment.Length % 4;
        if (remainder == 1)
        {
            return false;
        }

        var padded = remainder == 0 || segment.Contains('=', StringComparison.Ordinal)
            ? segment
            : segment + new string('=', 4 - remainder);

        if (padded.Length % 4 != 0)
        {
            return false;
        }

        var buffer = new byte[(padded.Length / 4) * 3];
        if (!Convert.TryFromBase64String(padded, buffer, out var bytesWritten) ||
            bytesWritten < minBytes ||
            bytesWritten > maxBytes)
        {
            CryptographicOperations.ZeroMemory(buffer);
            return false;
        }

        if (bytesWritten == buffer.Length)
        {
            decoded = buffer;
        }
        else
        {
            decoded = buffer[..bytesWritten];
            CryptographicOperations.ZeroMemory(buffer);
        }

        return true;
    }

    private static void ZeroParsed(ParsedPhcHash parsed)
    {
        if (parsed.Salt is not null)
        {
            CryptographicOperations.ZeroMemory(parsed.Salt);
        }

        if (parsed.ExpectedHash is not null)
        {
            CryptographicOperations.ZeroMemory(parsed.ExpectedHash);
        }
    }

    [LoggerMessage(
        EventId = 2001,
        Level = LogLevel.Debug,
        Message = "Memory locking (mlock) failed during Argon2 operation; falling back to unlocked zeroed memory.")]
    private static partial void LogMemoryLockFallback(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 2002,
        Level = LogLevel.Warning,
        Message = "Argon2 password verification rejected due to invalid hash parameters.")]
    private static partial void LogVerificationError(ILogger logger, Exception exception);

    private readonly record struct ParsedPhcHash(
        int MemorySizeKiB,
        int Iterations,
        int DegreeOfParallelism,
        byte[] Salt,
        byte[] ExpectedHash);
}
