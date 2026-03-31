# Cemsamy.AspNetCore.TokenRevocationKit

`Cemsamy.AspNetCore.TokenRevocationKit` provides token blacklist services for JWT logout and token revocation flows in ASP.NET Core.

## Target

- `.NET 10 LTS`
- namespace: `Cemsamy.AspNetCore.TokenRevocationKit`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.TokenRevocationKit
```

## Public API

- `services.AddTokenRevocationKit(configuration)`
- `ITokenBlacklistService`
- `InMemoryTokenBlacklistService`
- `RedisTokenBlacklistService`
- `HybridTokenBlacklistService`

## Configuration

```json
{
  "TokenRevocation": {
    "Provider": "Hybrid",
    "RedisConnectionString": "localhost:6379",
    "RedisInstanceName": "token-revocation:",
    "CacheKeyPrefix": "token-revocation:blacklist:"
  }
}
```

## Program.cs

```csharp
using Cemsamy.AspNetCore.TokenRevocationKit;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddTokenRevocationKit(builder.Configuration);
```

## Minimal Usage

Blacklist a token on logout:

```csharp
public sealed class LogoutService
{
    private readonly ITokenBlacklistService _tokenBlacklistService;

    public LogoutService(ITokenBlacklistService tokenBlacklistService)
    {
        _tokenBlacklistService = tokenBlacklistService;
    }

    public Task LogoutAsync(string accessToken, DateTime expiresAtUtc, CancellationToken cancellationToken)
    {
        var remainingLifetime = expiresAtUtc - DateTime.UtcNow;
        return _tokenBlacklistService.BlacklistTokenAsync(accessToken, remainingLifetime, cancellationToken);
    }
}
```

Reject blacklisted tokens in a middleware:

```csharp
app.Use(async (context, next) =>
{
    var blacklist = context.RequestServices.GetRequiredService<ITokenBlacklistService>();
    var authHeader = context.Request.Headers.Authorization.ToString();

    if (authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
    {
        var token = authHeader["Bearer ".Length..].Trim();
        if (await blacklist.IsBlacklistedAsync(token, context.RequestAborted))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }
    }

    await next();
});
```

## Provider Modes

- `InMemory`: single-process development and local testing.
- `Redis`: distributed revocation for scaled-out deployments.
- `Hybrid`: Redis-backed revocation with local fallback behavior.

## Notes

- Revocation entries expire with the original token lifetime.
- Tokens are hashed before they are persisted in memory or Redis.
- If `IDistributedCache` is already registered, the package reuses it.
