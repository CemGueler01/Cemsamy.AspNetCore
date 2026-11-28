using System.Threading.RateLimiting;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

internal sealed class FailClosedRateLimiter : RateLimiter
{
    public static readonly FailClosedRateLimiter Instance = new();

    private FailClosedRateLimiter()
    {
    }

    public override TimeSpan? IdleDuration => Timeout.InfiniteTimeSpan;

    public override RateLimiterStatistics? GetStatistics() => null;

    protected override RateLimitLease AttemptAcquireCore(int permitCount) => FailedLease.Instance;

    protected override ValueTask<RateLimitLease> AcquireAsyncCore(
        int permitCount,
        CancellationToken cancellationToken) =>
        ValueTask.FromResult<RateLimitLease>(FailedLease.Instance);

    private sealed class FailedLease : RateLimitLease
    {
        public static readonly FailedLease Instance = new();

        public override bool IsAcquired => false;

        public override IEnumerable<string> MetadataNames => [];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            metadata = null;
            return false;
        }
    }
}
