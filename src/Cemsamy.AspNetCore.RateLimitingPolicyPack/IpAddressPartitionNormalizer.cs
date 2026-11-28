using System.Net;
using System.Net.Sockets;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

internal static class IpAddressPartitionNormalizer
{
    public const string FallbackUnknownKey = "fallback:unknown";
    public const string OverflowSharedKey = "overflow:shared";

    public static string? NormalizeIpPartitionKey(
        IPAddress? clientIp,
        RateLimitPartitioningOptions partitioning)
    {
        if (clientIp is null)
        {
            return null;
        }

        if (partitioning.NormalizeIpv4MappedIpv6 && clientIp.IsIPv4MappedToIPv6)
        {
            clientIp = clientIp.MapToIPv4();
        }

        if (clientIp.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> ipv4Bytes = stackalloc byte[4];
            if (!clientIp.TryWriteBytes(ipv4Bytes, out int written) || written != 4)
            {
                return null;
            }

            ApplyCidrMask(ipv4Bytes, partitioning.Ipv4PrefixLength);
            var maskedIpv4 = new IPAddress(ipv4Bytes);
            return $"ip:v4:{maskedIpv4}/{partitioning.Ipv4PrefixLength}";
        }

        if (clientIp.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> ipv6Bytes = stackalloc byte[16];
            if (!clientIp.TryWriteBytes(ipv6Bytes, out int written) || written != 16)
            {
                return null;
            }

            // Constructing IPAddress from raw bytes strips any interface ScopeId.
            ApplyCidrMask(ipv6Bytes, partitioning.Ipv6PrefixLength);
            var maskedIpv6 = new IPAddress(ipv6Bytes);
            return $"ip:v6:{maskedIpv6}/{partitioning.Ipv6PrefixLength}";
        }

        return null;
    }

    public static (string? PartitionKey, bool IsFailClosed) ResolvePartitionKey(
        HttpContext httpContext,
        string policyName,
        RateLimitPolicyOptions policyOptions,
        RateLimitingPolicyPackOptions packOptions)
    {
        if (packOptions.CustomPartitionKeyResolver is not null)
        {
            string? customKey = packOptions.CustomPartitionKeyResolver(httpContext, policyName);
            if (!string.IsNullOrWhiteSpace(customKey))
            {
                return ($"custom:{customKey}", false);
            }
        }

        if (policyOptions.PartitionStrategy == PartitionKeyStrategy.AuthenticatedUserOrIp &&
            httpContext.User.Identity?.IsAuthenticated == true)
        {
            foreach (string claimType in packOptions.Partitioning.UserIdClaimTypes)
            {
                string? userId = httpContext.User.FindFirst(claimType)?.Value;
                if (!string.IsNullOrWhiteSpace(userId))
                {
                    return ($"user:{userId}", false);
                }
            }
        }

        string? ipKey = NormalizeIpPartitionKey(
            httpContext.Connection.RemoteIpAddress,
            packOptions.Partitioning);

        if (ipKey is not null)
        {
            return (ipKey, false);
        }

        if (packOptions.Partitioning.MissingClientIpBehavior == MissingClientIpBehavior.FailClosed)
        {
            return (null, true);
        }

        return (FallbackUnknownKey, false);
    }

    public static long? ComputeRetryAfterSeconds(RateLimitLease lease, TimeSpan? defaultRetryAfter)
    {
        TimeSpan? rawRetryAfter = null;

        if (lease.TryGetMetadata(MetadataName.RetryAfter, out TimeSpan metadataRetryAfter))
        {
            rawRetryAfter = metadataRetryAfter;
        }
        else if (defaultRetryAfter.HasValue)
        {
            rawRetryAfter = defaultRetryAfter.Value;
        }

        if (!rawRetryAfter.HasValue)
        {
            return null;
        }

        return NormalizeRetryAfterSeconds(rawRetryAfter.Value);
    }

    public static long NormalizeRetryAfterSeconds(TimeSpan retryAfter)
    {
        if (retryAfter <= TimeSpan.Zero)
        {
            return 1L;
        }

        double totalSeconds = retryAfter.TotalSeconds;
        if (double.IsNaN(totalSeconds) || totalSeconds <= 0d)
        {
            return 1L;
        }

        if (totalSeconds >= long.MaxValue)
        {
            return long.MaxValue;
        }

        double ceiling = Math.Ceiling(totalSeconds);
        return ceiling >= long.MaxValue
            ? long.MaxValue
            : Math.Max(1L, (long)ceiling);
    }

    private static void ApplyCidrMask(Span<byte> bytes, int prefixLength)
    {
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;

        if (fullBytes < bytes.Length)
        {
            if (remainingBits > 0)
            {
                byte mask = (byte)(0xFF << (8 - remainingBits));
                bytes[fullBytes] &= mask;
                bytes[(fullBytes + 1)..].Clear();
            }
            else
            {
                bytes[fullBytes..].Clear();
            }
        }
    }
}
