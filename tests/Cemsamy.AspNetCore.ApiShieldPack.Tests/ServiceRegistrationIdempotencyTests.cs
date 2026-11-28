using System.IO.Compression;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Cemsamy.AspNetCore.ApiShieldPack.Tests;

public sealed class ServiceRegistrationIdempotencyTests
{
    [Fact]
    public void DoubleAddApiShieldPack_DoesNotDuplicateCompressionProvidersOrMimeTypes()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ApiShield:Cors:AllowedOrigins:0"] = "https://app.example.com"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddApiShieldPack(config);
        services.AddApiShieldPack(config, options =>
        {
            options.Compression.BrotliLevel = CompressionLevel.Optimal;
        });

        using var provider = services.BuildServiceProvider();

        var shieldOptions = provider.GetRequiredService<IOptions<ApiShieldPackOptions>>().Value;
        Assert.False(shieldOptions.Compression.EnableForHttps);
        Assert.Equal(CompressionLevel.Optimal, shieldOptions.Compression.BrotliLevel);

        var compressionOptions = provider.GetRequiredService<IOptions<ResponseCompressionOptions>>().Value;
        Assert.False(compressionOptions.EnableForHttps);
        Assert.Equal(2, compressionOptions.Providers.Count);

        var mimeTypes = compressionOptions.MimeTypes.ToList();
        Assert.Equal(mimeTypes.Count, mimeTypes.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Contains("application/problem+json", mimeTypes, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("image/svg+xml", mimeTypes, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParameterlessOverload_UsesSafeDefaults()
    {
        var services = new ServiceCollection();
        services.AddApiShieldPack(options =>
        {
            options.Cors.AllowedOrigins.Add("https://app.example.com");
        });

        using var provider = services.BuildServiceProvider();
        var shieldOptions = provider.GetRequiredService<IOptions<ApiShieldPackOptions>>().Value;

        Assert.False(shieldOptions.Compression.EnableForHttps);
        Assert.False(shieldOptions.Cors.AllowCredentials);
        Assert.Equal("0", shieldOptions.SecurityHeaders.XXssProtection);
        Assert.Equal("same-origin", shieldOptions.SecurityHeaders.CrossOriginResourcePolicy);
        Assert.Equal("none", shieldOptions.SecurityHeaders.XPermittedCrossDomainPolicies);
        Assert.True(shieldOptions.SecurityHeaders.RemovePoweredByHeader);
        Assert.True(shieldOptions.SecurityHeaders.PreserveExistingHeaders);
        Assert.Equal(ApiShieldPackDefaults.DefaultValidationProblemType, shieldOptions.ProblemDetails.ValidationProblemType);
    }
}
