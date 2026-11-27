using Xunit;

namespace Cemsamy.AspNetCore.JwtSecurityCore.Tests;

public sealed class SmokeTests
{
    [Fact]
    public void Options_DefaultsAreDefined()
    {
        var options = new JwtSecurityOptions();
        Assert.Equal("Jwt", JwtSecurityOptions.SectionName);
        Assert.True(options.AccessTokenExpirationMinutes > 0);
    }
}
