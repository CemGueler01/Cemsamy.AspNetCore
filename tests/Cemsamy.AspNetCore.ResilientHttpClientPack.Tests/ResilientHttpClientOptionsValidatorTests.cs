using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack.Tests;

public sealed class ResilientHttpClientOptionsValidatorTests
{
    public static IEnumerable<object[]> InvalidClientConfigurations()
    {
        yield return
        [
            "ConnectTimeoutZero",
            (Action<ResilientHttpClientOptions>)(o => o.Transport.ConnectTimeout = TimeSpan.Zero)
        ];
        yield return
        [
            "ConnectTimeoutExceedsAttemptTimeout",
            (Action<ResilientHttpClientOptions>)(o => o.Transport.ConnectTimeout = o.AttemptTimeout + TimeSpan.FromSeconds(1))
        ];
        yield return
        [
            "AttemptTimeoutZero",
            (Action<ResilientHttpClientOptions>)(o => o.AttemptTimeout = TimeSpan.Zero)
        ];
        yield return
        [
            "TotalRequestTimeoutNotGreaterThanAttemptTimeout",
            (Action<ResilientHttpClientOptions>)(o => o.TotalRequestTimeout = o.AttemptTimeout)
        ];
        yield return
        [
            "SamplingDurationBelowDoubleAttemptTimeout",
            (Action<ResilientHttpClientOptions>)(o =>
            {
                o.AttemptTimeout = TimeSpan.FromSeconds(10);
                o.TotalRequestTimeout = TimeSpan.FromSeconds(30);
                o.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(19);
            })
        ];
        yield return
        [
            "FailureRatioZero",
            (Action<ResilientHttpClientOptions>)(o => o.CircuitBreaker.FailureRatio = 0.0)
        ];
        yield return
        [
            "FailureRatioAboveOne",
            (Action<ResilientHttpClientOptions>)(o => o.CircuitBreaker.FailureRatio = 1.01)
        ];
        yield return
        [
            "FailureRatioNaN",
            (Action<ResilientHttpClientOptions>)(o => o.CircuitBreaker.FailureRatio = double.NaN)
        ];
        yield return
        [
            "MinimumThroughputBelowTwo",
            (Action<ResilientHttpClientOptions>)(o => o.CircuitBreaker.MinimumThroughput = 1)
        ];
        yield return
        [
            "BreakDurationBelow500ms",
            (Action<ResilientHttpClientOptions>)(o => o.CircuitBreaker.BreakDuration = TimeSpan.FromMilliseconds(499))
        ];
        yield return
        [
            "MaxRetryAttemptsNegative",
            (Action<ResilientHttpClientOptions>)(o => o.Retry.MaxRetryAttempts = -1)
        ];
        yield return
        [
            "MaxRetryAttemptsAboveTen",
            (Action<ResilientHttpClientOptions>)(o => o.Retry.MaxRetryAttempts = 11)
        ];
        yield return
        [
            "PooledConnectionIdleExceedsLifetime",
            (Action<ResilientHttpClientOptions>)(o =>
            {
                o.Transport.PooledConnectionLifetime = TimeSpan.FromMinutes(1);
                o.Transport.PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2);
            })
        ];
        yield return
        [
            "PooledConnectionLifetimeZero",
            (Action<ResilientHttpClientOptions>)(o => o.Transport.PooledConnectionLifetime = TimeSpan.Zero)
        ];
        yield return
        [
            "MaxAutomaticRedirectionsZero",
            (Action<ResilientHttpClientOptions>)(o => o.Transport.MaxAutomaticRedirections = 0)
        ];
        yield return
        [
            "MaxAutomaticRedirectionsAboveTen",
            (Action<ResilientHttpClientOptions>)(o => o.Transport.MaxAutomaticRedirections = 11)
        ];
        yield return
        [
            "RelativeBaseAddress",
            (Action<ResilientHttpClientOptions>)(o => o.BaseAddress = new Uri("/relative/path", UriKind.Relative))
        ];
        yield return
        [
            "FtpBaseAddress",
            (Action<ResilientHttpClientOptions>)(o => o.BaseAddress = new Uri("ftp://files.example.test"))
        ];
        yield return
        [
            "UndefinedProfile",
            (Action<ResilientHttpClientOptions>)(o => o.Profile = (ResilientHttpClientProfile)999)
        ];
        yield return
        [
            "UndefinedSafetyMode",
            (Action<ResilientHttpClientOptions>)(o => o.Retry.SafetyMode = (RetrySafetyMode)999)
        ];
        yield return
        [
            "BlankIdempotencyKeyHeaderName",
            (Action<ResilientHttpClientOptions>)(o =>
            {
                o.Retry.SafetyMode = RetrySafetyMode.SafeMethodsOrIdempotencyKey;
                o.Retry.IdempotencyKeyHeaderName = "   ";
            })
        ];
        yield return
        [
            "WhitespaceAdditionalRedactedHeader",
            (Action<ResilientHttpClientOptions>)(o => o.AdditionalRedactedHeaders.Add("  "))
        ];
    }

    [Theory]
    [MemberData(nameof(InvalidClientConfigurations))]
    public void ValidateOnStart_RejectsInvalidClientConfiguration(string scenario, Action<ResilientHttpClientOptions> mutate)
    {
        Assert.False(string.IsNullOrWhiteSpace(scenario));

        var services = new ServiceCollection();
        services.AddHttpClient("BadClient")
            .AddToolkitResilience(mutate);

        using var sp = services.BuildServiceProvider();
        var startupValidators = sp.GetServices<IStartupValidator>();

        var ex = Assert.Throws<OptionsValidationException>(() =>
        {
            foreach (var validator in startupValidators)
            {
                validator.Validate();
            }
        });

        Assert.NotEmpty(ex.Failures);
    }

    [Fact]
    public void ValidateOnStart_RejectsConflictingOrBlankClientNamesInPackOptions()
    {
        var services = new ServiceCollection();
        services.AddResilientHttpClientPack(pack =>
        {
            pack.Clients[ResilientHttpClientNames.ExternalAuth] = new ResilientHttpClientOptions();
        });

        using var sp = services.BuildServiceProvider();
        var startupValidators = sp.GetServices<IStartupValidator>();

        Assert.Throws<OptionsValidationException>(() =>
        {
            foreach (var validator in startupValidators)
            {
                validator.Validate();
            }
        });
    }

    [Fact]
    public void ValidateOnStart_AcceptsAllBuiltInPresets()
    {
        var services = new ServiceCollection();
        services.AddResilientHttpClientPack(pack =>
        {
            pack.Clients["StandardClient"] = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.Standard);
            pack.Clients["FastClient"] = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.FastFail);
            pack.Clients["JobClient"] = ResilientHttpClientOptions.CreatePreset(ResilientHttpClientProfile.BackgroundJob);
        });

        using var sp = services.BuildServiceProvider();
        foreach (var validator in sp.GetServices<IStartupValidator>())
        {
            validator.Validate();
        }
    }
}
