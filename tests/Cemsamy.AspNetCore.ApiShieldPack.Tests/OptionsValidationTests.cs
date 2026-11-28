using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

namespace Cemsamy.AspNetCore.ApiShieldPack.Tests;

public sealed class OptionsValidationTests
{
    [Fact]
    public async Task ValidateOnStart_RejectsWildcardOriginWithCredentials()
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Production,
            options =>
            {
                options.Cors.AllowedOrigins.Add("*");
                options.Cors.AllowCredentials = true;
            }));

        Assert.Contains(ex.Failures, f => f.Contains("'*'", StringComparison.Ordinal) && f.Contains("AllowCredentials", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateOnStart_RejectsMixedWildcardAndExplicitOrigins()
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Production,
            options =>
            {
                options.Cors.AllowedOrigins.Add("*");
                options.Cors.AllowedOrigins.Add("https://app.example.com");
            }));

        Assert.Contains(ex.Failures, f => f.Contains("mix '*'", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("https://app.example.com/")]
    [InlineData("https://app.example.com/api")]
    [InlineData("https://app.example.com?foo=bar")]
    [InlineData("https://user:pass@app.example.com")]
    [InlineData("not-a-uri")]
    [InlineData("ftp://app.example.com")]
    public async Task ValidateOnStart_RejectsMalformedOrTrailingSlashOrigins(string invalidOrigin)
    {
        await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Production,
            options => options.Cors.AllowedOrigins.Add(invalidOrigin)));
    }

    [Fact]
    public async Task ValidateOnStart_RejectsEmptyAllowedOriginsOutsideDevelopment()
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Production,
            _ => { }));

        Assert.Contains(ex.Failures, f => f.Contains("outside Development", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateOnStart_RejectsNonHttpsOriginWithCredentialsOutsideDevelopment()
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Production,
            options =>
            {
                options.Cors.AllowedOrigins.Add("http://app.example.com");
                options.Cors.AllowCredentials = true;
            }));

        Assert.Contains(ex.Failures, f => f.Contains("HTTPS", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateOnStart_AllowsNonHttpsOriginWithCredentials_WhenExplicitlyOptedIn()
    {
        using var host = await StartHostAsync(
            Environments.Production,
            options =>
            {
                options.Cors.AllowedOrigins.Add("http://app.example.com");
                options.Cors.AllowCredentials = true;
                options.Cors.AllowNonHttpsOriginsWithCredentials = true;
            });

        Assert.NotNull(host);
    }

    [Theory]
    [InlineData("nosniff\r\nInjected: evil")]
    [InlineData("nosniff\nInjected: evil")]
    [InlineData("nosniff\0")]
    public async Task ValidateOnStart_RejectsCrlfAndControlCharsInSecurityHeaders(string maliciousValue)
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Development,
            options => options.SecurityHeaders.XContentTypeOptions = maliciousValue));

        Assert.Contains(ex.Failures, f => f.Contains("control characters", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("1")]
    [InlineData("1; mode=block")]
    [InlineData("invalid")]
    public async Task ValidateOnStart_RejectsDisallowedXXssProtectionValues(string invalidXss)
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Development,
            options => options.SecurityHeaders.XXssProtection = invalidXss));

        Assert.Contains(ex.Failures, f => f.Contains("XXssProtection", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0")]
    public async Task ValidateOnStart_AllowsValidXXssProtectionValues(string? validXss)
    {
        using var host = await StartHostAsync(
            Environments.Development,
            options => options.SecurityHeaders.XXssProtection = validXss);

        Assert.NotNull(host);
    }

    [Theory]
    [InlineData("unsafe")]
    [InlineData("SAME-ORIGIN")]
    public async Task ValidateOnStart_RejectsInvalidCorpValues(string invalidCorp)
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Development,
            options => options.SecurityHeaders.CrossOriginResourcePolicy = invalidCorp));

        Assert.Contains(ex.Failures, f => f.Contains("CrossOriginResourcePolicy", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateOnStart_RejectsDevelopmentToolPrefixWithoutLeadingSlash()
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Development,
            options => options.SecurityHeaders.DevelopmentToolPathPrefixes.Add("swagger")));

        Assert.Contains(ex.Failures, f => f.Contains("must start with '/'", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateOnStart_RejectsInvalidHstsPreloadConfiguration()
    {
        var ex1 = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Development,
            options =>
            {
                options.Hsts.Preload = true;
                options.Hsts.IncludeSubDomains = false;
                options.Hsts.MaxAge = TimeSpan.FromDays(365);
            }));

        Assert.Contains(ex1.Failures, f => f.Contains("IncludeSubDomains", StringComparison.Ordinal));

        var ex2 = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Development,
            options =>
            {
                options.Hsts.Preload = true;
                options.Hsts.IncludeSubDomains = true;
                options.Hsts.MaxAge = TimeSpan.FromDays(30);
            }));

        Assert.Contains(ex2.Failures, f => f.Contains("365 days", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateOnStart_RejectsOpenForwardedHeadersWithoutTrustedProxies()
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => StartHostAsync(
            Environments.Development,
            options => options.ForwardedHeaders.Enabled = true));

        Assert.Contains(ex.Failures, f => f.Contains("KnownProxies", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ValidateOnStart_AllowsForwardedHeaders_WithValidProxyOrTrustAllOptIn()
    {
        using var hostWithProxy = await StartHostAsync(
            Environments.Development,
            options =>
            {
                options.ForwardedHeaders.Enabled = true;
                options.ForwardedHeaders.KnownProxies.Add("10.0.0.1");
                options.ForwardedHeaders.KnownNetworks.Add("10.0.0.0/8");
            });

        using var hostTrustAll = await StartHostAsync(
            Environments.Development,
            options =>
            {
                options.ForwardedHeaders.Enabled = true;
                options.ForwardedHeaders.TrustAllProxies = true;
            });

        Assert.NotNull(hostWithProxy);
        Assert.NotNull(hostTrustAll);
    }

    [Fact]
    public async Task UseApiShieldPack_ThrowsInvalidOperationException_WhenAddApiShieldPackNotCalled()
    {
        using var host = new HostBuilder()
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.Configure(_ => { });
            })
            .Build();

        var services = new ServiceCollection();
        var appBuilder = new ApplicationBuilder(services.BuildServiceProvider());

        var ex = Assert.Throws<InvalidOperationException>(() => appBuilder.UseApiShieldPack());
        Assert.Contains("AddApiShieldPack", ex.Message, StringComparison.Ordinal);
        await Task.CompletedTask;
    }

    private static async Task<IHost> StartHostAsync(
        string environmentName,
        Action<ApiShieldPackOptions> configure)
    {
        var host = new HostBuilder()
            .UseEnvironment(environmentName)
            .ConfigureAppConfiguration(cfg => cfg.AddInMemoryCollection(new Dictionary<string, string?>()))
            .ConfigureWebHost(webBuilder =>
            {
                webBuilder.UseTestServer();
                webBuilder.ConfigureServices((ctx, services) =>
                {
                    services.AddRouting();
                    services.AddApiShieldPack(ctx.Configuration, configure);
                });
                webBuilder.Configure(app =>
                {
                    app.UseApiShieldPack();
                });
            })
            .Build();

        await host.StartAsync();
        return host;
    }
}
