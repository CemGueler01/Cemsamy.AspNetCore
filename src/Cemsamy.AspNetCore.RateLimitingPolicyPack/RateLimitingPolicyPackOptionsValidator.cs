using Microsoft.Extensions.Options;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

/// <summary>
/// Validates <see cref="RateLimitingPolicyPackOptions"/> at application startup and on options reload.
/// </summary>
public sealed class RateLimitingPolicyPackOptionsValidator : IValidateOptions<RateLimitingPolicyPackOptions>
{
    private static readonly HashSet<string> BuiltInPolicyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        RateLimitingPolicyNames.Auth,
        RateLimitingPolicyNames.PasswordReset,
        RateLimitingPolicyNames.Api
    };

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, RateLimitingPolicyPackOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        var errors = new List<string>();

        ValidatePartitioning(options.Partitioning, errors);

        int maxAllowedQueueLimit = options.Partitioning?.MaxAllowedQueueLimit ?? 0;

        ValidatePolicy("Auth", options.Auth, maxAllowedQueueLimit, errors);
        ValidatePolicy("PasswordReset", options.PasswordReset, maxAllowedQueueLimit, errors);
        ValidatePolicy("Api", options.Api, maxAllowedQueueLimit, errors);
        ValidateGlobal(options.Global, maxAllowedQueueLimit, errors);
        ValidateAdditionalPolicies(options.AdditionalPolicies, maxAllowedQueueLimit, errors);
        ValidateUserClaimsUsage(options, errors);
        ValidateProblemDetails(options.ProblemDetails, errors);

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }

    private static void ValidatePartitioning(RateLimitPartitioningOptions? partitioning, List<string> errors)
    {
        if (partitioning is null)
        {
            errors.Add("RateLimitingPolicyPack:Partitioning must not be null.");
            return;
        }

        if (partitioning.Ipv4PrefixLength is < 1 or > 32)
        {
            errors.Add("RateLimitingPolicyPack:Partitioning:Ipv4PrefixLength must be between 1 and 32.");
        }

        if (partitioning.Ipv6PrefixLength is < 1 or > 128)
        {
            errors.Add("RateLimitingPolicyPack:Partitioning:Ipv6PrefixLength must be between 1 and 128.");
        }

        if (!Enum.IsDefined(partitioning.MissingClientIpBehavior))
        {
            errors.Add(
                $"Invalid RateLimitingPolicyPack:Partitioning:MissingClientIpBehavior value '{partitioning.MissingClientIpBehavior}'.");
        }

        if (partitioning.MaxTrackedPartitionsPerPolicy <= 0)
        {
            errors.Add("RateLimitingPolicyPack:Partitioning:MaxTrackedPartitionsPerPolicy must be greater than 0.");
        }

        if (partitioning.MaxAllowedQueueLimit < 0)
        {
            errors.Add("RateLimitingPolicyPack:Partitioning:MaxAllowedQueueLimit must be 0 or greater.");
        }

        foreach (var claimType in partitioning.UserIdClaimTypes)
        {
            if (string.IsNullOrWhiteSpace(claimType))
            {
                errors.Add("RateLimitingPolicyPack:Partitioning:UserIdClaimTypes must not contain null or whitespace entries.");
                break;
            }
        }
    }

    private static void ValidateGlobal(GlobalRateLimitOptions? global, int maxAllowedQueueLimit, List<string> errors)
    {
        if (global is null)
        {
            errors.Add("RateLimitingPolicyPack:Global must not be null.");
            return;
        }

        ValidatePolicy("Global", global, maxAllowedQueueLimit, errors);

        foreach (var path in global.ExcludedPaths)
        {
            if (string.IsNullOrWhiteSpace(path) || !path.StartsWith('/'))
            {
                errors.Add(
                    $"RateLimitingPolicyPack:Global:ExcludedPaths entry '{path}' must be a non-empty path starting with '/'.");
            }
        }
    }

    private static void ValidateAdditionalPolicies(
        IDictionary<string, RateLimitPolicyOptions> additionalPolicies,
        int maxAllowedQueueLimit,
        List<string> errors)
    {
        foreach (var (policyName, policyOptions) in additionalPolicies)
        {
            if (string.IsNullOrWhiteSpace(policyName))
            {
                errors.Add("RateLimitingPolicyPack:AdditionalPolicies must not contain null or whitespace policy names.");
                continue;
            }

            if (BuiltInPolicyNames.Contains(policyName))
            {
                errors.Add(
                    $"RateLimitingPolicyPack:AdditionalPolicies cannot redefine built-in policy '{policyName}'. Configure the corresponding built-in property instead.");
                continue;
            }

            ValidatePolicy($"AdditionalPolicies:{policyName}", policyOptions, maxAllowedQueueLimit, errors);
        }
    }

    private static void ValidateUserClaimsUsage(RateLimitingPolicyPackOptions options, List<string> errors)
    {
        if (options.Partitioning is null)
        {
            return;
        }

        bool usesAuthenticatedUserStrategy =
            options.Auth?.PartitionStrategy == PartitionKeyStrategy.AuthenticatedUserOrIp ||
            options.PasswordReset?.PartitionStrategy == PartitionKeyStrategy.AuthenticatedUserOrIp ||
            options.Api?.PartitionStrategy == PartitionKeyStrategy.AuthenticatedUserOrIp ||
            options.Global?.PartitionStrategy == PartitionKeyStrategy.AuthenticatedUserOrIp ||
            options.AdditionalPolicies.Values.Any(p => p?.PartitionStrategy == PartitionKeyStrategy.AuthenticatedUserOrIp);

        if (usesAuthenticatedUserStrategy && options.Partitioning.UserIdClaimTypes.Count == 0)
        {
            errors.Add(
                "RateLimitingPolicyPack:Partitioning:UserIdClaimTypes must contain at least one claim type when AuthenticatedUserOrIp is used.");
        }
    }

    private static void ValidatePolicy(
        string policyLabel,
        RateLimitPolicyOptions? policy,
        int maxAllowedQueueLimit,
        List<string> errors)
    {
        if (policy is null)
        {
            errors.Add($"RateLimitingPolicyPack:{policyLabel} must not be null.");
            return;
        }

        if (!Enum.IsDefined(policy.Algorithm))
        {
            errors.Add($"Invalid RateLimitingPolicyPack:{policyLabel}:Algorithm value '{policy.Algorithm}'.");
        }

        if (!Enum.IsDefined(policy.PartitionStrategy))
        {
            errors.Add($"Invalid RateLimitingPolicyPack:{policyLabel}:PartitionStrategy value '{policy.PartitionStrategy}'.");
        }

        if (!Enum.IsDefined(policy.QueueProcessingOrder))
        {
            errors.Add(
                $"Invalid RateLimitingPolicyPack:{policyLabel}:QueueProcessingOrder value '{policy.QueueProcessingOrder}'.");
        }

        if (policy.PermitLimit <= 0)
        {
            errors.Add($"RateLimitingPolicyPack:{policyLabel}:PermitLimit must be greater than 0.");
        }

        if (policy.QueueLimit < 0)
        {
            errors.Add($"RateLimitingPolicyPack:{policyLabel}:QueueLimit must be 0 or greater.");
        }
        else if (maxAllowedQueueLimit >= 0 && policy.QueueLimit > maxAllowedQueueLimit)
        {
            errors.Add(
                $"RateLimitingPolicyPack:{policyLabel}:QueueLimit ({policy.QueueLimit}) exceeds Partitioning:MaxAllowedQueueLimit ({maxAllowedQueueLimit}).");
        }

        switch (policy.Algorithm)
        {
            case RateLimiterAlgorithm.SlidingWindow:
                if (policy.Window <= TimeSpan.Zero)
                {
                    errors.Add($"RateLimitingPolicyPack:{policyLabel}:Window must be greater than TimeSpan.Zero.");
                }

                if (policy.SegmentsPerWindow <= 0)
                {
                    errors.Add($"RateLimitingPolicyPack:{policyLabel}:SegmentsPerWindow must be greater than 0.");
                }

                break;

            case RateLimiterAlgorithm.FixedWindow:
                if (policy.Window <= TimeSpan.Zero)
                {
                    errors.Add($"RateLimitingPolicyPack:{policyLabel}:Window must be greater than TimeSpan.Zero.");
                }

                break;

            case RateLimiterAlgorithm.TokenBucket:
                if (policy.TokensPerPeriod <= 0)
                {
                    errors.Add($"RateLimitingPolicyPack:{policyLabel}:TokensPerPeriod must be greater than 0.");
                }

                if (policy.ReplenishmentPeriod <= TimeSpan.Zero)
                {
                    errors.Add($"RateLimitingPolicyPack:{policyLabel}:ReplenishmentPeriod must be greater than TimeSpan.Zero.");
                }

                break;
        }
    }

    private static void ValidateProblemDetails(RateLimitProblemDetailsOptions? problemDetails, List<string> errors)
    {
        if (problemDetails is null)
        {
            errors.Add("RateLimitingPolicyPack:ProblemDetails must not be null.");
            return;
        }

        if (string.IsNullOrWhiteSpace(problemDetails.Type) ||
            !Uri.TryCreate(problemDetails.Type, UriKind.RelativeOrAbsolute, out _))
        {
            errors.Add("RateLimitingPolicyPack:ProblemDetails:Type must be a non-empty valid URI reference.");
        }

        if (string.IsNullOrWhiteSpace(problemDetails.Title))
        {
            errors.Add("RateLimitingPolicyPack:ProblemDetails:Title must not be null or whitespace.");
        }

        if (problemDetails.DefaultRetryAfter.HasValue && problemDetails.DefaultRetryAfter.Value <= TimeSpan.Zero)
        {
            errors.Add("RateLimitingPolicyPack:ProblemDetails:DefaultRetryAfter must be greater than TimeSpan.Zero when specified.");
        }
    }
}
