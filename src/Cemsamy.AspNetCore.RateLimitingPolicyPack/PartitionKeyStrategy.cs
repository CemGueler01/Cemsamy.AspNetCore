namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Determines how rate-limiting partition keys are derived from an incoming request.
/// </summary>
public enum PartitionKeyStrategy
{
    /// <summary>
    /// Partition strictly by normalized client IP address from <c>Connection.RemoteIpAddress</c>.
    /// </summary>
    ClientIp = 0,

    /// <summary>
    /// Partition by verified authenticated user claim when <c>HttpContext.User.Identity.IsAuthenticated</c>
    /// is <see langword="true"/>, falling back to normalized client IP address otherwise.
    /// </summary>
    AuthenticatedUserOrIp = 1
}
