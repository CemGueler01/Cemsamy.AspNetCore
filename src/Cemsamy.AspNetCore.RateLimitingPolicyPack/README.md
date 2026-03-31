# Cemsamy.AspNetCore.RateLimitingPolicyPack

`Cemsamy.AspNetCore.RateLimitingPolicyPack` provides production-oriented ASP.NET Core rate-limiting policies with a single registration call and a standardized `429` response.

## Target

- `.NET 10 LTS`
- namespace: `Cemsamy.AspNetCore.RateLimitingPolicyPack`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.RateLimitingPolicyPack
```

## Public API

- `services.AddRateLimitingPolicyPack()`
- `app.UseRateLimitingPolicyPack()`
- `RateLimitingPolicyNames.Auth`
- `RateLimitingPolicyNames.PasswordReset`
- `RateLimitingPolicyNames.Api`

## Program.cs

```csharp
using Cemsamy.AspNetCore.RateLimitingPolicyPack;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddRateLimitingPolicyPack();

var app = builder.Build();

app.UseRateLimitingPolicyPack();
app.MapControllers();

app.Run();
```

## Default Policies

- `RateLimitingPolicyNames.Auth`: `10` requests per minute
- `RateLimitingPolicyNames.PasswordReset`: `3` requests per 5 minutes
- `RateLimitingPolicyNames.Api`: `60` requests per minute

The package also configures a global fallback of `60` requests per minute per remote IP.

## Minimal Usage

Controller usage:

```csharp
using Cemsamy.AspNetCore.RateLimitingPolicyPack;
using Microsoft.AspNetCore.RateLimiting;

[EnableRateLimiting(RateLimitingPolicyNames.Auth)]
[ApiController]
[Route("api/auth")]
public sealed class AuthController : ControllerBase
{
}
```

Minimal API usage:

```csharp
app.MapPost("/auth/login", LoginHandler)
   .RequireRateLimiting(RateLimitingPolicyNames.Auth);
```

## `429` Response

```json
{
  "error": "rate_limit_exceeded",
  "message": "Too many requests. Please try again later.",
  "retryAfterSeconds": 60
}
```

## Notes

- Policies are partitioned by remote IP address, with `"anonymous"` as a fallback.
- The defaults are intentionally conservative for public APIs.
