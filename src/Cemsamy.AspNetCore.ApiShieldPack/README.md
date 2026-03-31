# Cemsamy.AspNetCore.ApiShieldPack

`Cemsamy.AspNetCore.ApiShieldPack` bundles API hardening primitives for ASP.NET Core: response compression, environment-aware CORS, consistent validation problem responses, and security headers.

## Target

- `.NET 10 LTS`
- namespace: `Cemsamy.AspNetCore.ApiShieldPack`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.ApiShieldPack
```

## Public API

- `services.AddApiShieldPack(configuration, environment)`
- `app.UseApiShieldPack()`
- `ApiShieldPackDefaults.CorsPolicyName`

## Configuration

```json
{
  "ApiShield": {
    "Cors": {
      "AllowedOrigins": [
        "https://app.example.com",
        "https://admin.example.com"
      ]
    }
  }
}
```

## Program.cs

```csharp
using Cemsamy.AspNetCore.ApiShieldPack;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddApiShieldPack(builder.Configuration, builder.Environment);

var app = builder.Build();

app.UseApiShieldPack();
app.MapControllers();

app.Run();
```

## Behavior

`UseApiShieldPack()` enables:

- `UseResponseCompression()`
- `UseCors(ApiShieldPackDefaults.CorsPolicyName)`
- security headers on every response
- structured `application/problem+json` validation responses

## Validation Response Example

```json
{
  "type": "urn:cemsamy:api-shield-pack:validation-error",
  "title": "Request validation failed.",
  "status": 400,
  "instance": "/api/users",
  "traceId": "00-b8e8...",
  "errors": {
    "Email": [
      "The Email field is required."
    ]
  }
}
```

## Notes

- In `Development`, CORS allows any origin and the CSP is relaxed for local tooling paths.
- Outside `Development`, `ApiShield:Cors:AllowedOrigins` is required and CSP becomes strict.
- The package does not replace routing or controllers; it only hardens the existing API pipeline.
