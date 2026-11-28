using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests;

public sealed class OptionsValidationAndRegistrationTests
{
    [Fact]
    public void AddRateLimitingPolicyPack_DefaultOptions_PassesValidation()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddRateLimitingPolicyPack();

        using ServiceProvider provider = services.BuildServiceProvider();
        RateLimitingPolicyPackOptions options = provider.GetRequiredService<IOptions<RateLimitingPolicyPackOptions>>().Value;

        Assert.Equal(10, options.Auth.PermitLimit);
        Assert.Equal(5, options.PasswordReset.PermitLimit);
        Assert.Equal(TimeSpan.FromMinutes(5), options.PasswordReset.Window);
        Assert.Equal(100, options.Api.PermitLimit);
        Assert.Equal(PartitionKeyStrategy.AuthenticatedUserOrIp, options.Api.PartitionStrategy);
        Assert.True(options.Global.BypassWhenEndpointHasPolicy);
        Assert.True(options.Global.BypassCorsPreflight);
        Assert.Equal(64, options.Partitioning.Ipv6PrefixLength);
        Assert.True(options.Partitioning.NormalizeIpv4MappedIpv6);
        Assert.Equal(10_000, options.Partitioning.MaxTrackedPartitionsPerPolicy);
        Assert.Equal(100, options.Partitioning.MaxAllowedQueueLimit);
        Assert.Equal("https://tools.ietf.org/html/rfc6585#section-4", options.ProblemDetails.Type);
        Assert.Null(options.ProblemDetails.DefaultRetryAfter);
    }

    [Fact]
    public void AddRateLimitingPolicyPack_CalledMultipleTimes_IsIdempotent()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["RateLimitingPolicyPack:Auth:PermitLimit"] = "15"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();

        services.AddRateLimitingPolicyPack();
        services.AddRateLimitingPolicyPack(config);
        services.AddRateLimitingPolicyPack(options => options.PasswordReset.PermitLimit = 7);

        using ServiceProvider provider = services.BuildServiceProvider();
        RateLimitingPolicyPackOptions packOptions = provider.GetRequiredService<IOptions<RateLimitingPolicyPackOptions>>().Value;
        RateLimiterOptions limiterOptions = provider.GetRequiredService<IOptions<RateLimiterOptions>>().Value;

        Assert.Equal(15, packOptions.Auth.PermitLimit);
        Assert.Equal(7, packOptions.PasswordReset.PermitLimit);
        Assert.NotNull(limiterOptions.GlobalLimiter);
        Assert.NotNull(limiterOptions.OnRejected);
    }

    [Fact]
    public void AddRateLimitingPolicyPack_BindsFromCustomConfigurationSection()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CustomRateLimit:Api:PermitLimit"] = "250",
                ["CustomRateLimit:Api:Algorithm"] = "TokenBucket",
                ["CustomRateLimit:Api:TokensPerPeriod"] = "50",
                ["CustomRateLimit:Api:ReplenishmentPeriod"] = "00:00:30",
                ["CustomRateLimit:Partitioning:Ipv6PrefixLength"] = "56",
                ["CustomRateLimit:Partitioning:MissingClientIpBehavior"] = "FailClosed",
                ["CustomRateLimit:ProblemDetails:DefaultRetryAfter"] = "00:00:20"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddRateLimitingPolicyPack(config, "CustomRateLimit");

        using ServiceProvider provider = services.BuildServiceProvider();
        RateLimitingPolicyPackOptions options = provider.GetRequiredService<IOptions<RateLimitingPolicyPackOptions>>().Value;

        Assert.Equal(250, options.Api.PermitLimit);
        Assert.Equal(RateLimiterAlgorithm.TokenBucket, options.Api.Algorithm);
        Assert.Equal(50, options.Api.TokensPerPeriod);
        Assert.Equal(TimeSpan.FromSeconds(30), options.Api.ReplenishmentPeriod);
        Assert.Equal(56, options.Partitioning.Ipv6PrefixLength);
        Assert.Equal(MissingClientIpBehavior.FailClosed, options.Partitioning.MissingClientIpBehavior);
        Assert.Equal(TimeSpan.FromSeconds(20), options.ProblemDetails.DefaultRetryAfter);
    }

    [Fact]
    public void UseRateLimitingPolicyPack_WithoutRegistration_ThrowsInvalidOperationException()
    {
        var services = new ServiceCollection();
        using ServiceProvider provider = services.BuildServiceProvider();
        var app = new ApplicationBuilder(provider);

        var ex = Assert.Throws<InvalidOperationException>(() => app.UseRateLimitingPolicyPack());
        Assert.Contains("AddRateLimitingPolicyPack", ex.Message, StringComparison.Ordinal);
    }

    public static IEnumerable<object[]> InvalidConfigurations()
    {
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.Ipv4PrefixLength = 0)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.Ipv4PrefixLength = 33)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.Ipv6PrefixLength = 0)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.Ipv6PrefixLength = 129)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.MaxTrackedPartitionsPerPolicy = 0)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.MaxAllowedQueueLimit = -1)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Auth.PermitLimit = 0)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Auth.QueueLimit = 101)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Auth.Window = TimeSpan.Zero)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Auth.SegmentsPerWindow = 0)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o =>
        {
            o.Api.Algorithm = RateLimiterAlgorithm.TokenBucket;
            o.Api.TokensPerPeriod = 0;
        })];
        yield return [new Action<RateLimitingPolicyPackOptions>(o =>
        {
            o.Api.Algorithm = RateLimiterAlgorithm.TokenBucket;
            o.Api.ReplenishmentPeriod = TimeSpan.Zero;
        })];
        yield return [new Action<RateLimitingPolicyPackOptions>(o =>
            o.AdditionalPolicies[RateLimitingPolicyNames.Auth] = new RateLimitPolicyOptions())];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Global.ExcludedPaths.Add("no-leading-slash"))];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.ProblemDetails.Title = "   ")];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.ProblemDetails.Type = "")];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.ProblemDetails.DefaultRetryAfter = TimeSpan.Zero)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.UserIdClaimTypes.Clear())];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Auth.Algorithm = (RateLimiterAlgorithm)999)];
        yield return [new Action<RateLimitingPolicyPackOptions>(o => o.Partitioning.MissingClientIpBehavior = (MissingClientIpBehavior)999)];
    }

    [Theory]
    [MemberData(nameof(InvalidConfigurations))]
    public async Task ValidateOnStart_InvalidOptionsMatrix_ThrowsOptionsValidationException(
        Action<RateLimitingPolicyPackOptions> mutate)
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Services.AddRateLimitingPolicyPack(mutate);

        using IHost host = builder.Build();
        await Assert.ThrowsAsync<OptionsValidationException>(() => host.StartAsync());
    }
}
