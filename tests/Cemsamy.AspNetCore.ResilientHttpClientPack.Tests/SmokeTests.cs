using Xunit;

namespace Cemsamy.AspNetCore.ResilientHttpClientPack.Tests;

public sealed class SmokeTests
{
    [Fact]
    public void ClientNames_AreDefined()
    {
        Assert.Equal("ExternalAuth", ResilientHttpClientNames.ExternalAuth);
        Assert.Equal("ExternalApi", ResilientHttpClientNames.ExternalApi);
    }
}
