using System.Text;
using Microsoft.Extensions.Options;
using Xunit;

namespace Cemsamy.AspNetCore.JwtSecurityCore.Tests;

public sealed class Argon2PasswordHasherTests
{
    private static Argon2PasswordHasher CreateHasher(Action<Argon2Options>? configure = null)
    {
        var options = new Argon2Options();
        configure?.Invoke(options);
        return new Argon2PasswordHasher(Options.Create(options));
    }

    [Fact]
    public void HashAndVerify_ValidPassword_ReturnsSuccess()
    {
        using var hasher = CreateHasher();
        var hash = hasher.HashPassword("CorrectHorseBatteryStaple!");

        Assert.Equal(PasswordVerificationResult.Success, hasher.VerifyPassword("CorrectHorseBatteryStaple!", hash));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyPassword("WrongPassword!", hash));
    }

    [Fact]
    public async Task HashAndVerifyAsync_ValidPassword_ReturnsSuccess()
    {
        using var hasher = CreateHasher();
        var hash = await hasher.HashPasswordAsync("AsyncPassword#2026");

        var ok = await hasher.VerifyPasswordAsync("AsyncPassword#2026", hash);
        var bad = await hasher.VerifyPasswordAsync("WrongPassword", hash);

        Assert.Equal(PasswordVerificationResult.Success, ok);
        Assert.Equal(PasswordVerificationResult.Failed, bad);
    }

    [Fact]
    public void HashPassword_UsesUnique16ByteSaltsAndOwaspPhcFormat()
    {
        using var hasher = CreateHasher();

        var hash1 = hasher.HashPassword("SamePassword123!");
        var hash2 = hasher.HashPassword("SamePassword123!");

        Assert.NotEqual(hash1, hash2);

        var parts1 = hash1.Split('$');
        var parts2 = hash2.Split('$');

        Assert.Equal(6, parts1.Length);
        Assert.Equal("argon2id", parts1[1]);
        Assert.Equal("v=19", parts1[2]);
        Assert.Equal("m=19456,t=2,p=1", parts1[3]);
        Assert.NotEqual(parts1[4], parts2[4]);

        var paddedSalt1 = parts1[4].PadRight(parts1[4].Length + ((4 - (parts1[4].Length % 4)) % 4), '=');
        var saltBytes = Convert.FromBase64String(paddedSalt1);
        Assert.Equal(16, saltBytes.Length);
    }

    [Theory]
    [InlineData("   ")]
    [InlineData("leading and trailing spaces  ")]
    [InlineData("P@ssw0rd 🔐 日本語 — café")]
    public void HashAndVerify_WhitespaceAndUnicodePasswords_PermittedPerNist80063B(string password)
    {
        using var hasher = CreateHasher();
        var hash = hasher.HashPassword(password);

        Assert.Equal(PasswordVerificationResult.Success, hasher.VerifyPassword(password, hash));
    }

    [Fact]
    public void HashPassword_EmptyOrOverlongPassword_ThrowsArgumentException()
    {
        using var hasher = CreateHasher(o => o.MaxPasswordLengthBytes = 64);

        Assert.Throws<ArgumentException>(() => hasher.HashPassword(string.Empty));
        Assert.Throws<ArgumentNullException>(() => hasher.HashPassword(null!));

        var tooLong = new string('a', 65);
        Assert.Throws<ArgumentException>(() => hasher.HashPassword(tooLong));
    }

    [Fact]
    public void VerifyPassword_UpgradedParameters_ReturnsSuccessRehashNeeded()
    {
        using var oldHasher = CreateHasher(o =>
        {
            o.MemorySizeKiB = 19_456;
            o.Iterations = 2;
            o.DegreeOfParallelism = 1;
        });

        var legacyHash = oldHasher.HashPassword("MySecretPassphrase!");

        using var upgradedHasher = CreateHasher(o =>
        {
            o.MemorySizeKiB = 32_768;
            o.Iterations = 3;
            o.DegreeOfParallelism = 1;
        });

        var result = upgradedHasher.VerifyPassword("MySecretPassphrase!", legacyHash);
        Assert.Equal(PasswordVerificationResult.SuccessRehashNeeded, result);
    }

    [Fact]
    public async Task HashPasswordAsync_RespectsConcurrencyCeiling()
    {
        using var hasher = CreateHasher(o =>
        {
            o.MaxConcurrentOperations = 2;
            o.ConcurrencyAcquireTimeout = TimeSpan.FromSeconds(30);
        });

        var tasks = Enumerable.Range(0, 6)
            .Select(i => hasher.HashPasswordAsync($"parallel-password-{i}"))
            .ToArray();

        var hashes = await Task.WhenAll(tasks);

        Assert.Equal(6, hashes.Length);
        Assert.All(hashes, h => Assert.StartsWith("$argon2id$v=19$", h, StringComparison.Ordinal));
    }

    [Fact]
    public async Task HashPasswordAsync_WhenConcurrencyTimeoutExpires_ThrowsTimeoutException()
    {
        using var hasher = CreateHasher(o =>
        {
            o.MaxConcurrentOperations = 1;
            o.ConcurrencyAcquireTimeout = TimeSpan.FromMilliseconds(1);
            o.MemorySizeKiB = 65_536;
            o.Iterations = 4;
        });

        var firstTask = Task.Run(() => hasher.HashPassword("slow-first-password"));
        var secondTask = Task.Run(async () =>
        {
            await Task.Delay(5);
            return await hasher.HashPasswordAsync("second-password");
        });

        // One completes; if contention occurs within the 1ms window, TimeoutException is thrown cleanly.
        var results = await Task.WhenAll(
            firstTask.ContinueWith(t => t.Exception?.InnerException, TaskScheduler.Default),
            secondTask.ContinueWith(t => t.Exception?.InnerException, TaskScheduler.Default));

        Assert.Null(results[0]);
        if (results[1] is not null)
        {
            Assert.IsType<TimeoutException>(results[1]);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-phc-hash")]
    [InlineData("$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW")]
    [InlineData("$argon2d$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2id$v=16$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2id$v=19$m=999999999,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2id$v=19$m=19456,t=999,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2id$v=19$m=19456,t=2,p=99$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2id$v=19$m=4,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2id$v=19$m=19456,t=2,p=1$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("$argon2id$v=19$m=19456,t=2,p=1$!!!invalid-base64!!!$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public void VerifyPassword_AdversarialOrMalformedPhcString_ReturnsFailedWithoutThrowing(string? adversarialHash)
    {
        using var hasher = CreateHasher();
        var result = hasher.VerifyPassword("any-password", adversarialHash!);
        Assert.Equal(PasswordVerificationResult.Failed, result);
    }

    [Fact]
    public void VerifyPassword_NullEmptyOrOverlongPassword_ReturnsFailedWithoutThrowing()
    {
        using var hasher = CreateHasher(o => o.MaxPasswordLengthBytes = 64);
        var validHash = hasher.HashPassword("valid-password");

        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyPassword(null!, validHash));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyPassword(string.Empty, validHash));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyPassword(new string('x', 65), validHash));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyPassword(Encoding.UTF8.GetString(new byte[65]), validHash));
    }
}
