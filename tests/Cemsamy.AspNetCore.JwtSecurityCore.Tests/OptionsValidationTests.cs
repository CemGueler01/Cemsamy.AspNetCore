using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Cemsamy.AspNetCore.JwtSecurityCore.Tests;

public sealed class OptionsValidationTests
{
    private const string ValidSecret256 = "V4l1d-S3cur3-Signing-Key-With-32-Plus-Bytes!";
    private const string ValidSecret384 = "V4l1d-S3cur3-Signing-Key-With-At-Least-48-Utf8-Bytes-Long!";
    private const string ValidSecret512 = "V4l1d-S3cur3-Signing-Key-With-At-Least-64-Utf8-Bytes-Long-For-HS512!";

    [Fact]
    public void JwtSecurityOptions_Defaults_AreHardened()
    {
        var options = new JwtSecurityOptions();

        Assert.Equal(string.Empty, options.SecretKey);
        Assert.Equal(string.Empty, options.Issuer);
        Assert.Equal(string.Empty, options.Audience);
        Assert.Equal(SecurityAlgorithms.HmacSha256, options.SigningAlgorithm);
        Assert.Equal(15, options.AccessTokenExpirationMinutes);
        Assert.Equal(7, options.RefreshTokenExpirationDays);
        Assert.Equal(TimeSpan.FromSeconds(30), options.ClockSkew);
        Assert.False(options.MapInboundClaims);
        Assert.False(options.IncludeErrorDetails);
        Assert.False(options.SaveToken);
        Assert.True(options.RequireHttpsMetadata);
        Assert.True(options.EnforceExplicitTokenTypes);
    }

    [Fact]
    public void Argon2Options_Defaults_FollowOwaspRecommendations()
    {
        var options = new Argon2Options();

        Assert.Equal(19_456, options.MemorySizeKiB);
        Assert.Equal(2, options.Iterations);
        Assert.Equal(1, options.DegreeOfParallelism);
        Assert.Equal(16, options.SaltLengthBytes);
        Assert.Equal(32, options.HashLengthBytes);
        Assert.Equal(1024, options.MaxPasswordLengthBytes);
        Assert.InRange(options.MaxConcurrentOperations, 1, 8);
        Assert.Equal(131_072, options.MaxVerifyMemorySizeKiB);
        Assert.Equal(10, options.MaxVerifyIterations);
        Assert.Equal(8, options.MaxVerifyDegreeOfParallelism);
        Assert.False(options.RequireLockedMemory);
    }

    [Theory]
    [InlineData("")]
    [InlineData("                                ")]
    [InlineData("too-short-key-under-32-bytes!")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("abababababababababababababababab")]
    [InlineData("YOUR_KEY_HERE_MIN_32_CHARS_LONG!")]
    [InlineData("YOUR_SUPER_LONG_SECRET_KEY_AT_LEAST_32_CHARS")]
    [InlineData("changeme-super-secret-signing-key")]
    public void ValidateOnStart_WeakOrPlaceholderSecretKey_FailsValidation(string secretKey)
    {
        var services = new ServiceCollection();
        services.AddJwtSecurityCore(opts =>
        {
            opts.SecretKey = secretKey;
            opts.Issuer = "https://auth.example.test";
            opts.Audience = "https://api.example.test";
        });

        using var provider = services.BuildServiceProvider();
        var startupValidator = provider.GetRequiredService<IStartupValidator>();
        Assert.Throws<OptionsValidationException>(() => startupValidator.Validate());
    }

    [Fact]
    public void ValidateOnStart_AlgorithmSpecificKeyByteLength_Enforced()
    {
        var validator = new JwtSecurityOptionsValidator();

        var hs384TooShort = new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = "https://auth.example.test",
            Audience = "https://api.example.test",
            SigningAlgorithm = SecurityAlgorithms.HmacSha384
        };
        Assert.True(validator.Validate(null, hs384TooShort).Failed);

        var hs384Valid = new JwtSecurityOptions
        {
            SecretKey = ValidSecret384,
            Issuer = "https://auth.example.test",
            Audience = "https://api.example.test",
            SigningAlgorithm = SecurityAlgorithms.HmacSha384
        };
        Assert.True(validator.Validate(null, hs384Valid).Succeeded);

        var hs512TooShort = new JwtSecurityOptions
        {
            SecretKey = ValidSecret384,
            Issuer = "https://auth.example.test",
            Audience = "https://api.example.test",
            SigningAlgorithm = SecurityAlgorithms.HmacSha512
        };
        Assert.True(validator.Validate(null, hs512TooShort).Failed);

        var hs512Valid = new JwtSecurityOptions
        {
            SecretKey = ValidSecret512,
            Issuer = "https://auth.example.test",
            Audience = "https://api.example.test",
            SigningAlgorithm = SecurityAlgorithms.HmacSha512
        };
        Assert.True(validator.Validate(null, hs512Valid).Succeeded);
    }

    [Fact]
    public void Validate_MultiByteUtf8Key_ValidatedByUtf8ByteCount()
    {
        var validator = new JwtSecurityOptionsValidator();

        // 20 chars, >= 32 UTF-8 bytes, >= 8 distinct characters
        var multiByteSecret = "äöüß€£¥©®™1234567890";
        Assert.True(multiByteSecret.Length < 32);
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(multiByteSecret) >= 32);

        var opts = new JwtSecurityOptions
        {
            SecretKey = multiByteSecret,
            Issuer = "https://auth.example.test",
            Audience = "https://api.example.test"
        };

        Assert.True(validator.Validate(null, opts).Succeeded);
    }

    [Theory]
    [InlineData("", "https://api.example.test")]
    [InlineData("YourApplication", "https://api.example.test")]
    [InlineData("https://auth.example.test", "")]
    [InlineData("https://auth.example.test", "YourApplicationClient")]
    public void Validate_InvalidOrPlaceholderIssuerAudience_Fails(string issuer, string audience)
    {
        var validator = new JwtSecurityOptionsValidator();
        var opts = new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = issuer,
            Audience = audience
        };

        Assert.True(validator.Validate(null, opts).Failed);
    }

    [Fact]
    public void Validate_BoundsAndAlgorithmChecks_Enforced()
    {
        var validator = new JwtSecurityOptionsValidator();

        Assert.True(validator.Validate(null, new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = "iss",
            Audience = "aud",
            SigningAlgorithm = SecurityAlgorithms.RsaSha256
        }).Failed);

        Assert.True(validator.Validate(null, new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = "iss",
            Audience = "aud",
            AccessTokenExpirationMinutes = 0
        }).Failed);

        Assert.True(validator.Validate(null, new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = "iss",
            Audience = "aud",
            AccessTokenExpirationMinutes = 1441
        }).Failed);

        Assert.True(validator.Validate(null, new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = "iss",
            Audience = "aud",
            RefreshTokenExpirationDays = 366
        }).Failed);

        Assert.True(validator.Validate(null, new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = "iss",
            Audience = "aud",
            ClockSkew = TimeSpan.FromMinutes(6)
        }).Failed);

        Assert.True(validator.Validate(null, new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            RefreshTokenSecretKey = ValidSecret256,
            Issuer = "iss",
            Audience = "aud"
        }).Failed);

        Assert.True(validator.Validate(null, new JwtSecurityOptions
        {
            SecretKey = ValidSecret256,
            Issuer = "iss",
            Audience = "aud",
            RefreshTokenAudience = "aud"
        }).Failed);
    }

    [Fact]
    public void Argon2OptionsValidator_EnforcesOwaspMinimumsAndResourceCeilings()
    {
        var validator = new Argon2OptionsValidator();

        Assert.True(validator.Validate(null, new Argon2Options()).Succeeded);

        Assert.True(validator.Validate(null, new Argon2Options { MemorySizeKiB = 1024 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { Iterations = 1 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { DegreeOfParallelism = 0 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { SaltLengthBytes = 8 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { HashLengthBytes = 8 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { MaxConcurrentOperations = 0 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { MaxVerifyMemorySizeKiB = 1024 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { MaxVerifyIterations = 1 }).Failed);
        Assert.True(validator.Validate(null, new Argon2Options { MaxVerifyDegreeOfParallelism = 0 }).Failed);
    }

    [Fact]
    public void AddJwtSecurityCore_RegistersSingletonServicesAndIsIdempotent()
    {
        var services = new ServiceCollection();

        services.AddJwtSecurityCore(opts =>
        {
            opts.SecretKey = ValidSecret256;
            opts.Issuer = "https://auth.example.test";
            opts.Audience = "https://api.example.test";
        });

        services.AddJwtSecurityCore(opts =>
        {
            opts.SigningKeyId = "rotated-id";
        });

        var hasherDescriptor = Assert.Single(services, d => d.ServiceType == typeof(IPasswordHasher));
        var tokenDescriptor = Assert.Single(services, d => d.ServiceType == typeof(IJwtTokenService));

        Assert.Equal(ServiceLifetime.Singleton, hasherDescriptor.Lifetime);
        Assert.Equal(ServiceLifetime.Singleton, tokenDescriptor.Lifetime);

        using var provider = services.BuildServiceProvider();
        var s1 = provider.GetRequiredService<IJwtTokenService>();
        var s2 = provider.GetRequiredService<IJwtTokenService>();
        Assert.Same(s1, s2);
    }

    [Fact]
    public void AddJwtSecurityCore_WithIConfiguration_BindsJwtAndArgon2SectionsAndValidatesOnStart()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Jwt:SecretKey"] = ValidSecret256,
                ["Jwt:Issuer"] = "https://cfg.example.test",
                ["Jwt:Audience"] = "https://cfg-api.example.test",
                ["Jwt:AccessTokenExpirationMinutes"] = "20",
                ["Argon2:MemorySizeKiB"] = "24576",
                ["Argon2:Iterations"] = "3"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddJwtSecurityCore(config);

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IStartupValidator>().Validate();

        var jwt = provider.GetRequiredService<IOptions<JwtSecurityOptions>>().Value;
        var argon2 = provider.GetRequiredService<IOptions<Argon2Options>>().Value;

        Assert.Equal("https://cfg.example.test", jwt.Issuer);
        Assert.Equal(20, jwt.AccessTokenExpirationMinutes);
        Assert.Equal(24_576, argon2.MemorySizeKiB);
        Assert.Equal(3, argon2.Iterations);
    }
}
