using Xunit;

namespace Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests;

public sealed class SmokeTests
{
    [Fact]
    public void PolicyNames_AreDefined()
    {
        Assert.Equal("auth", RateLimitingPolicyNames.Auth);
        Assert.Equal("password-reset", RateLimitingPolicyNames.PasswordReset);
        Assert.Equal("api", RateLimitingPolicyNames.Api);
    }
}
