using Xunit;

namespace Cemsamy.AspNetCore.TokenRevocationKit.Tests;

public sealed class SmokeTests
{
    [Fact]
    public void ProviderEnum_ContainsExpectedValues()
    {
        Assert.True(Enum.IsDefined(TokenRevocationProvider.InMemory));
        Assert.True(Enum.IsDefined(TokenRevocationProvider.Redis));
        Assert.True(Enum.IsDefined(TokenRevocationProvider.Hybrid));
    }
}
