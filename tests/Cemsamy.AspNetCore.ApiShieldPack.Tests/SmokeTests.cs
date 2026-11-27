using Xunit;

namespace Cemsamy.AspNetCore.ApiShieldPack.Tests;

public sealed class SmokeTests
{
    [Fact]
    public void Defaults_AreDefined()
    {
        Assert.Equal("ApiShield", ApiShieldPackDefaults.ConfigurationSectionName);
        Assert.False(string.IsNullOrWhiteSpace(ApiShieldPackDefaults.CorsPolicyName));
    }
}
