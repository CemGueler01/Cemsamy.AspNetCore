# Cemsamy.AspNetCore.ApiShieldPack

`Cemsamy.AspNetCore.ApiShieldPack` v2.0.0 bundles production-hardened API primitives for ASP.NET Core on `.NET 10 LTS`: BREACH-safe response compression, validated environment-aware CORS, HSTS, opt-in reverse-proxy forwarded headers, `OnStarting`-ordered security headers, and RFC 9110 `ProblemDetails` across both Minimal APIs and MVC.

## Target

- `.NET 10 LTS` (`net10.0`)
- Namespace: `Cemsamy.AspNetCore.ApiShieldPack`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.ApiShieldPack
```

## Public API

- `services.AddApiShieldPack(configuration, configure?)`
- `services.AddApiShieldPack(configure?)`
- `app.UseApiShieldPack()`
- `ApiShieldPackDefaults` (`ConfigurationSectionName = "ApiShield"`, `CorsPolicyName = "Cemsamy.AspNetCore.ApiShieldPack.Cors"`, `DefaultValidationProblemType`)
- `ApiShieldPackOptions` (`Compression`, `Cors`, `SecurityHeaders`, `Hsts`, `ProblemDetails`, `ForwardedHeaders`)
- `ApiShieldPackOptionsValidator` (registered with `ValidateOnStart()`)
- `SecurityHeadersMiddleware`

## Configuration

```json
{
  "ApiShield": {
    "Compression": {
      "Enabled": true,
      "EnableForHttps": false
    },
    "Cors": {
      "Enabled": true,
      "AllowedOrigins": [
        "https://app.example.com",
        "https://admin.example.com"
      ],
      "AllowCredentials": false
    },
    "SecurityHeaders": {
      "PreserveExistingHeaders": true,
      "XXssProtection": "0",
      "CrossOriginResourcePolicy": "same-origin",
      "RemovePoweredByHeader": true
    },
    "Hsts": {
      "Enabled": true,
      "MaxAge": "365.00:00:00",
      "IncludeSubDomains": true,
      "Preload": false
    },
    "ForwardedHeaders": {
      "Enabled": false,
      "KnownProxies": [ "10.0.0.10" ]
    }
  }
}
```

## Program.cs

```csharp
using Cemsamy.AspNetCore.ApiShieldPack;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddApiShieldPack(builder.Configuration);

var app = builder.Build();

app.UseApiShieldPack();
app.MapControllers();

app.Run();
```

## Middleware Pipeline Order

`UseApiShieldPack()` verifies `AddApiShieldPack(...)` was registered and configures the pipeline in hardened order:

1. `UseForwardedHeaders()` (when `ForwardedHeaders.Enabled` is `true`)
2. `UseExceptionHandler()` & `UseStatusCodePages()` (when `ProblemDetails` flags are `true`)
3. `UseHsts()` (outside `Development`, or when `Hsts.IncludeInDevelopment` is `true`)
4. `UseMiddleware<SecurityHeadersMiddleware>()` (applies headers in `Response.OnStarting`)
5. `UseResponseCompression()` (when `Compression.Enabled` is `true`)
6. `UseCors(ApiShieldPackDefaults.CorsPolicyName)` (when `Cors.Enabled` is `true`)

Because `SecurityHeadersMiddleware` runs before `UseCors()` and writes headers in `Response.OnStarting`, CORS preflight `204` responses receive security headers and endpoint `[ResponseCache]` / `Cache-Control` overrides are preserved.

## Breaking Changes from v1.0.0

- `AddApiShieldPack` no longer accepts a mandatory `IHostEnvironment` parameter (`IHostEnvironment` is resolved from DI).
- `Compression.EnableForHttps` defaults to `false` (BREACH mitigation; opt-in only).
- `Cors.AllowCredentials` defaults to `false` across all environments (opt-in only), and explicit `AllowedOrigins` are honored in `Development` too; startup validation rejects `"*"` + credentials, mixed `"*"`, trailing slashes, and malformed origins.
- `X-XSS-Protection` defaults to `"0"`; `Cross-Origin-Resource-Policy` (`same-origin`) and `X-Permitted-Cross-Domain-Policies` (`none`) are configurable; `X-Powered-By` is stripped by default.
- Validation `ProblemDetails.Type` defaults to `"https://tools.ietf.org/html/rfc9110#section-15.5.1"`, `traceId` prefers W3C `Activity.Current?.Id ?? httpContext.TraceIdentifier`, `instance` includes `Request.PathBase`, and Minimal API `AddProblemDetails()` is registered alongside MVC `ValidationProblemDetails(ModelState)`.
- `UseHsts()` is enabled outside `Development` by default; Development tool CSP matching uses segment boundaries (`PathString.StartsWithSegments`).
