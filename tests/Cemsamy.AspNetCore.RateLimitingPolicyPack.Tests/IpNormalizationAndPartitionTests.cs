using System.Net;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests;

public sealed class IpNormalizationAndPartitionTests
{
    [Theory]
    [InlineData("192.0.2.42", 32, "ip:v4:192.0.2.42/32")]
    [InlineData("192.0.2.42", 24, "ip:v4:192.0.2.0/24")]
    [InlineData("192.0.2.42", 16, "ip:v4:192.0.0.0/16")]
    [InlineData("198.51.100.77", 25, "ip:v4:198.51.100.0/25")]
    [InlineData("198.51.100.200", 25, "ip:v4:198.51.100.128/25")]
    public void NormalizeIpPartitionKey_Ipv4CidrMasking_MasksCorrectly(
        string addressText,
        int prefixLength,
        string expectedKey)
    {
        var partitioning = new RateLimitPartitioningOptions
        {
            Ipv4PrefixLength = prefixLength
        };

        string? actual = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse(addressText),
            partitioning);

        Assert.Equal(expectedKey, actual);
    }

    [Theory]
    [InlineData("2001:db8:abcd:1234:5678:9abc:def0:1111", 64, "ip:v6:2001:db8:abcd:1234::/64")]
    [InlineData("2001:db8:abcd:1234:ffff:ffff:ffff:ffff", 64, "ip:v6:2001:db8:abcd:1234::/64")]
    [InlineData("2001:db8:abcd:1234:5678::1", 56, "ip:v6:2001:db8:abcd:1200::/56")]
    [InlineData("2001:db8:abcd:1234:5678::1", 48, "ip:v6:2001:db8:abcd::/48")]
    [InlineData("2001:db8:abcd:1234:5678::1", 52, "ip:v6:2001:db8:abcd:1000::/52")]
    [InlineData("2001:db8:abcd:1234:5678::1", 60, "ip:v6:2001:db8:abcd:1230::/60")]
    [InlineData("2001:db8:abcd:1234::1", 128, "ip:v6:2001:db8:abcd:1234::1/128")]
    public void NormalizeIpPartitionKey_Ipv6CidrMasking_MasksCorrectly(
        string addressText,
        int prefixLength,
        string expectedKey)
    {
        var partitioning = new RateLimitPartitioningOptions
        {
            Ipv6PrefixLength = prefixLength
        };

        string? actual = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse(addressText),
            partitioning);

        Assert.Equal(expectedKey, actual);
    }

    [Fact]
    public void NormalizeIpPartitionKey_Ipv4MappedIpv6_UnwrapsBeforeMaskingAndDoesNotCollapse()
    {
        var partitioning = new RateLimitPartitioningOptions
        {
            Ipv4PrefixLength = 32,
            Ipv6PrefixLength = 64,
            NormalizeIpv4MappedIpv6 = true
        };

        string? mappedA = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("::ffff:192.0.2.1"),
            partitioning);
        string? mappedB = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("::ffff:192.0.2.2"),
            partitioning);
        string? nativeA = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("192.0.2.1"),
            partitioning);

        Assert.Equal("ip:v4:192.0.2.1/32", mappedA);
        Assert.Equal("ip:v4:192.0.2.2/32", mappedB);
        Assert.NotEqual(mappedA, mappedB);
        Assert.Equal(nativeA, mappedA);
    }

    [Fact]
    public void NormalizeIpPartitionKey_Ipv4MappedIpv6_WhenNormalizationDisabled_UsesIpv6Prefix()
    {
        var partitioning = new RateLimitPartitioningOptions
        {
            Ipv6PrefixLength = 64,
            NormalizeIpv4MappedIpv6 = false
        };

        string? mappedA = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("::ffff:192.0.2.1"),
            partitioning);
        string? mappedB = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("::ffff:192.0.2.2"),
            partitioning);

        Assert.StartsWith("ip:v6:", mappedA, StringComparison.Ordinal);
        Assert.Equal(mappedA, mappedB);
    }

    [Fact]
    public void NormalizeIpPartitionKey_StripsIpv6ScopeId()
    {
        var partitioning = new RateLimitPartitioningOptions
        {
            Ipv6PrefixLength = 128
        };

        string? scope12 = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("fe80::1%12"),
            partitioning);
        string? scope99 = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("fe80::1%99"),
            partitioning);
        string? noScope = IpAddressPartitionNormalizer.NormalizeIpPartitionKey(
            IPAddress.Parse("fe80::1"),
            partitioning);

        Assert.Equal("ip:v6:fe80::1/128", scope12);
        Assert.Equal(scope12, scope99);
        Assert.Equal(noScope, scope12);
    }

    [Fact]
    public void ResolvePartitionKey_EnforcesNamespaceIsolation()
    {
        var packOptions = new RateLimitingPolicyPackOptions();
        var userPolicy = new RateLimitPolicyOptions
        {
            PartitionStrategy = PartitionKeyStrategy.AuthenticatedUserOrIp
        };
        var ipPolicy = new RateLimitPolicyOptions
        {
            PartitionStrategy = PartitionKeyStrategy.ClientIp
        };

        var userNamedLikeIpContext = new DefaultHttpContext();
        userNamedLikeIpContext.Connection.RemoteIpAddress = IPAddress.Parse("127.0.0.1");
        userNamedLikeIpContext.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "127.0.0.1")],
            authenticationType: "Bearer"));

        var userNamedUnknownContext = new DefaultHttpContext();
        userNamedUnknownContext.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "unknown")],
            authenticationType: "Bearer"));

        var ipOnlyContext = new DefaultHttpContext();
        ipOnlyContext.Connection.RemoteIpAddress = IPAddress.Parse("127.0.0.1");

        var missingIpContext = new DefaultHttpContext();

        (string? userKey, bool userFail) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            userNamedLikeIpContext, RateLimitingPolicyNames.Api, userPolicy, packOptions);
        (string? unknownUserKey, bool unknownUserFail) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            userNamedUnknownContext, RateLimitingPolicyNames.Api, userPolicy, packOptions);
        (string? ipKey, bool ipFail) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            ipOnlyContext, RateLimitingPolicyNames.Auth, ipPolicy, packOptions);
        (string? fallbackKey, bool fallbackFail) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            missingIpContext, RateLimitingPolicyNames.Auth, ipPolicy, packOptions);

        Assert.False(userFail);
        Assert.False(unknownUserFail);
        Assert.False(ipFail);
        Assert.False(fallbackFail);

        Assert.Equal("user:127.0.0.1", userKey);
        Assert.Equal("user:unknown", unknownUserKey);
        Assert.Equal("ip:v4:127.0.0.1/32", ipKey);
        Assert.Equal(IpAddressPartitionNormalizer.FallbackUnknownKey, fallbackKey);
        Assert.NotEqual(userKey, ipKey);
        Assert.NotEqual(unknownUserKey, fallbackKey);
    }

    [Fact]
    public void ResolvePartitionKey_UnauthenticatedClaimsAreIgnored()
    {
        var packOptions = new RateLimitingPolicyPackOptions();
        var policy = new RateLimitPolicyOptions
        {
            PartitionStrategy = PartitionKeyStrategy.AuthenticatedUserOrIp
        };

        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("198.51.100.10");
        // Identity with no authenticationType has IsAuthenticated == false
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "spoofed-admin")]));

        (string? key, bool failClosed) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            context,
            RateLimitingPolicyNames.Api,
            policy,
            packOptions);

        Assert.False(failClosed);
        Assert.Equal("ip:v4:198.51.100.10/32", key);
    }

    [Fact]
    public void ResolvePartitionKey_MissingIpWithFailClosed_SignalsFailClosed()
    {
        var packOptions = new RateLimitingPolicyPackOptions
        {
            Partitioning = new RateLimitPartitioningOptions
            {
                MissingClientIpBehavior = MissingClientIpBehavior.FailClosed
            }
        };

        var context = new DefaultHttpContext();

        (string? key, bool failClosed) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            context,
            RateLimitingPolicyNames.Auth,
            packOptions.Auth,
            packOptions);

        Assert.True(failClosed);
        Assert.Null(key);
    }

    [Fact]
    public void ResolvePartitionKey_CustomResolverOverridesAndFallsBackWhenNull()
    {
        var packOptions = new RateLimitingPolicyPackOptions
        {
            CustomPartitionKeyResolver = (ctx, policyName) =>
                ctx.Request.Headers.TryGetValue("X-Tenant", out var tenant)
                    ? $"{policyName}:{tenant}"
                    : null
        };

        var withTenant = new DefaultHttpContext();
        withTenant.Request.Headers["X-Tenant"] = "acme";
        withTenant.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.1");

        var withoutTenant = new DefaultHttpContext();
        withoutTenant.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.1");

        (string? customKey, _) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            withTenant, RateLimitingPolicyNames.Api, packOptions.Api, packOptions);
        (string? fallbackIpKey, _) = IpAddressPartitionNormalizer.ResolvePartitionKey(
            withoutTenant, RateLimitingPolicyNames.Api, packOptions.Api, packOptions);

        Assert.Equal("custom:api:acme", customKey);
        Assert.Equal("ip:v4:10.0.0.1/32", fallbackIpKey);
    }

    [Theory]
    [InlineData(1, 1L)]
    [InlineData(999, 1L)]
    [InlineData(1000, 1L)]
    [InlineData(14200, 15L)]
    [InlineData(0, 1L)]
    [InlineData(-5000, 1L)]
    public void NormalizeRetryAfterSeconds_ClampsAndRoundsCeiling(int milliseconds, long expectedSeconds)
    {
        long actual = IpAddressPartitionNormalizer.NormalizeRetryAfterSeconds(
            TimeSpan.FromMilliseconds(milliseconds));

        Assert.Equal(expectedSeconds, actual);
    }

    [Fact]
    public void NormalizeRetryAfterSeconds_TimeSpanMaxValue_DoesNotOverflow()
    {
        long actual = IpAddressPartitionNormalizer.NormalizeRetryAfterSeconds(TimeSpan.MaxValue);

        Assert.True(actual > int.MaxValue);
        Assert.Equal(922_337_203_686L, actual);
    }

    [Fact]
    public void ComputeRetryAfterSeconds_AbsentMetadata_RespectsDefaultRetryAfter()
    {
        var leaseWithoutMetadata = new TestLease(retryAfter: null);

        long? omitted = IpAddressPartitionNormalizer.ComputeRetryAfterSeconds(leaseWithoutMetadata, null);
        long? defaulted = IpAddressPartitionNormalizer.ComputeRetryAfterSeconds(
            leaseWithoutMetadata,
            TimeSpan.FromSeconds(12.1));

        Assert.Null(omitted);
        Assert.Equal(13L, defaulted);
    }

    [Fact]
    public void ComputeRetryAfterSeconds_MetadataTakesPrecedenceOverDefault()
    {
        var leaseWithMetadata = new TestLease(retryAfter: TimeSpan.FromSeconds(14.2));

        long? actual = IpAddressPartitionNormalizer.ComputeRetryAfterSeconds(
            leaseWithMetadata,
            TimeSpan.FromSeconds(60));

        Assert.Equal(15L, actual);
    }

    private sealed class TestLease : RateLimitLease
    {
        private readonly TimeSpan? _retryAfter;

        public TestLease(TimeSpan? retryAfter)
        {
            _retryAfter = retryAfter;
        }

        public override bool IsAcquired => false;

        public override IEnumerable<string> MetadataNames =>
            _retryAfter.HasValue ? [MetadataName.RetryAfter.Name] : [];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            if (_retryAfter.HasValue && metadataName == MetadataName.RetryAfter.Name)
            {
                metadata = _retryAfter.Value;
                return true;
            }

            metadata = null;
            return false;
        }
    }
}
