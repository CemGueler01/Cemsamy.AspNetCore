# Cemsamy.AspNetCore.JwtSecurityCore

`Cemsamy.AspNetCore.JwtSecurityCore` provides production-hardened JWT token issuance, ASP.NET Core JWT bearer authentication, and OWASP-compliant Argon2id password hashing for `.NET 10` APIs.

## Target

- `.NET 10 LTS` (`net10.0`)
- Namespace: `Cemsamy.AspNetCore.JwtSecurityCore`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.JwtSecurityCore --version 2.0.0
```

## Key Features (v2.0.0)

- **Fail-Fast Startup Validation (`ValidateOnStart`)**:
  - `JwtSecurityOptionsValidator` enforces UTF-8 byte length (`>= 32` bytes for `HS256`, `>= 48` for `HS384`, `>= 64` for `HS512`), rejects known placeholder/low-entropy secrets and default identity placeholders, and bounds token lifetimes and `ClockSkew`.
  - `Argon2OptionsValidator` enforces OWASP Password Storage Cheat Sheet minimums (`m >= 19456` KiB, `t >= 2`, `p >= 1`, `salt >= 16` bytes) and bounded verification ceilings.
- **Hardened JWT Issuance & Validation (`JsonWebTokenHandler`)**:
  - Emits `at+jwt` access tokens and `rt+jwt` refresh tokens with `jti`, `sub`, `iat`, `nbf`, `exp`, and `token_type` claims via injectable `TimeProvider`.
  - Pins `ValidAlgorithms` (`HS256`/`HS384`/`HS512`), `RequireSignedTokens = true`, `RequireExpirationTime = true`, `ValidTypes`, and derives a separate refresh signing key via `HKDF-SHA256` when `RefreshTokenSecretKey` is not explicitly configured.
  - Supports zero-downtime key rotation via `SigningKeyId` and `PreviousSigningKeys`.
  - Synchronizes `TokenValidationParameters` between `IJwtTokenService` and `JwtBearerOptions` via `IOptionsMonitor<JwtSecurityOptions>`.
- **OWASP Argon2id Password Hashing (`Argon2PasswordHasher`)**:
  - Bounded concurrency via `SemaphoreSlim`, strict PHC pre-parsing before memory allocation, constant-time `CryptographicOperations.FixedTimeEquals`, explicit `ZeroMemory`, `SuccessRehashNeeded` parameter upgrade detection, and NIST SP 800-63B password handling (whitespace permitted, UTF-8 byte length capped).

## Configuration

Configure `Jwt` via user secrets, environment variables, or a secret store (never commit signing keys):

```json
{
  "Jwt": {
    "Issuer": "https://auth.example.com",
    "Audience": "https://api.example.com",
    "SigningKeyId": "key-2026-01",
    "AccessTokenExpirationMinutes": 15,
    "RefreshTokenExpirationDays": 7
  }
}
```

Set `Jwt__SecretKey` in the environment (at least 32 UTF-8 bytes of high-entropy key material for `HS256`).

## Program.cs

```csharp
using Cemsamy.AspNetCore.JwtSecurityCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddJwtSecurityCore(
    builder.Configuration,
    configureJwtBearer: bearer =>
    {
        // Optional hook for external checks such as TokenRevocationKit
    });

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();
```

## Usage

```csharp
public sealed class AuthService(IPasswordHasher passwordHasher, IJwtTokenService jwtTokenService)
{
    public async Task<JwtTokenPair> SignInAsync(
        Guid userId,
        string email,
        string role,
        string password,
        string storedHash,
        CancellationToken cancellationToken)
    {
        var verification = await passwordHasher.VerifyPasswordAsync(password, storedHash, cancellationToken);
        if (verification == PasswordVerificationResult.Failed)
        {
            throw new UnauthorizedAccessException("Invalid credentials.");
        }

        if (verification == PasswordVerificationResult.SuccessRehashNeeded)
        {
            var upgradedHash = await passwordHasher.HashPasswordAsync(password, cancellationToken);
            // Persist upgradedHash
        }

        return jwtTokenService.GenerateTokens(userId, email, role);
    }
}
```

## Breaking Changes from v1.0.0

- `JwtSecurityOptions` no longer defines default placeholder `SecretKey`, `Issuer`, or `Audience` values; startup validation fails fast if unconfigured.
- `AccessTokenExpirationMinutes` defaults to `15` (was `60`), `ClockSkew` defaults to `30s`, `MapInboundClaims` defaults to `false`, and `JwtBearerOptions.IncludeErrorDetails` defaults to `false`.
- `IPasswordHasher` and `IJwtTokenService` are registered as `Singleton` instead of `Scoped`.
- `IPasswordHasher.VerifyPassword` returns `PasswordVerificationResult` and returns `Failed` on malformed inputs instead of throwing.
- `IJwtTokenService` replaces `ValidateToken` and `ExtractUserIdFromRefreshToken` with `ValidateAccessTokenAsync` and lifetime-enforced `ValidateRefreshTokenAsync`, returning `JwtTokenPair` and `JwtTokenValidationResult`.
