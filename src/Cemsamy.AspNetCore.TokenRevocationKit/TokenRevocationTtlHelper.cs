namespace Cemsamy.AspNetCore.TokenRevocationKit;

internal static class TokenRevocationTtlHelper
{
    public static void ComputeExpiration(
        TimeProvider timeProvider,
        TimeSpan expiry,
        TokenRevocationOptions options,
        out DateTimeOffset now,
        out DateTimeOffset expiresAt,
        out TimeSpan effectiveTtl)
    {
        if (expiry <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(expiry), "Expiry must be greater than zero.");
        }

        now = timeProvider.GetUtcNow();
        ComputeClamped(now, expiry, options, out expiresAt, out effectiveTtl);
    }

    public static bool TryComputeExpiration(
        TimeProvider timeProvider,
        DateTimeOffset requestedExpiresAt,
        TokenRevocationOptions options,
        out DateTimeOffset now,
        out DateTimeOffset expiresAt,
        out TimeSpan effectiveTtl)
    {
        now = timeProvider.GetUtcNow();
        var remaining = requestedExpiresAt - now;
        var skew = options.ClockSkewBuffer > TimeSpan.Zero ? options.ClockSkewBuffer : TimeSpan.Zero;

        if (remaining <= TimeSpan.Zero)
        {
            // If ClockSkewBuffer covers a recently-expired token, keep the remaining buffer; otherwise skip.
            if (skew <= TimeSpan.Zero || -remaining >= skew)
            {
                expiresAt = default;
                effectiveTtl = TimeSpan.Zero;
                return false;
            }

            effectiveTtl = ClampToMaxEntryTtl(remaining + skew, now, options);
            expiresAt = now.Add(effectiveTtl);
            return true;
        }

        ComputeClamped(now, remaining, options, out expiresAt, out effectiveTtl);
        return true;
    }

    private static void ComputeClamped(
        DateTimeOffset now,
        TimeSpan baseExpiry,
        TokenRevocationOptions options,
        out DateTimeOffset expiresAt,
        out TimeSpan effectiveTtl)
    {
        var maxTtl = options.MaxEntryTtl > TimeSpan.Zero ? options.MaxEntryTtl : TimeSpan.FromDays(30);
        var skew = options.ClockSkewBuffer > TimeSpan.Zero ? options.ClockSkewBuffer : TimeSpan.Zero;

        TimeSpan withSkew;
        if (baseExpiry >= maxTtl)
        {
            withSkew = maxTtl;
        }
        else
        {
            var remainingToCap = maxTtl - baseExpiry;
            withSkew = skew >= remainingToCap ? maxTtl : baseExpiry + skew;
        }

        effectiveTtl = ClampToDateTimeOffsetMax(withSkew, now);
        expiresAt = now.Add(effectiveTtl);
    }

    private static TimeSpan ClampToMaxEntryTtl(TimeSpan candidate, DateTimeOffset now, TokenRevocationOptions options)
    {
        var maxTtl = options.MaxEntryTtl > TimeSpan.Zero ? options.MaxEntryTtl : TimeSpan.FromDays(30);
        var clamped = candidate > maxTtl ? maxTtl : candidate;
        return ClampToDateTimeOffsetMax(clamped, now);
    }

    private static TimeSpan ClampToDateTimeOffsetMax(TimeSpan candidate, DateTimeOffset now)
    {
        var maxAddable = DateTimeOffset.MaxValue - now;
        return candidate > maxAddable ? maxAddable : candidate;
    }
}
