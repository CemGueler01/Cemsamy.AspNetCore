# Cemsamy.AspNetCore.JwtSecurityCore

`Cemsamy.AspNetCore.JwtSecurityCore` provides JWT token issuance, JWT bearer registration, and Argon2id password hashing for ASP.NET Core APIs.

## Target

- `.NET 10 LTS`
- namespace: `Cemsamy.AspNetCore.JwtSecurityCore`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.JwtSecurityCore
```

## Public API

- `services.AddJwtSecurityCore(configuration)`
- `IPasswordHasher`
- `IJwtTokenService`
- `Argon2PasswordHasher`
- `JwtTokenService`

## Configuration

Add a `Jwt` section to `appsettings.json`:

```json
{
  "Jwt": {
    "SecretKey": "YOUR_SUPER_LONG_SECRET_KEY_AT_LEAST_32_CHARS",
    "Issuer": "YourApplication",
    "Audience": "YourApplicationClient",
    "AccessTokenExpirationMinutes": 60,
    "RefreshTokenExpirationDays": 7
  }
}
```

## Program.cs

```csharp
using Cemsamy.AspNetCore.JwtSecurityCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddJwtSecurityCore(builder.Configuration);

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();
```

## Minimal Usage

```csharp
public sealed class AuthService
{
    private readonly IPasswordHasher _passwordHasher;
    private readonly IJwtTokenService _jwtTokenService;

    public AuthService(IPasswordHasher passwordHasher, IJwtTokenService jwtTokenService)
    {
        _passwordHasher = passwordHasher;
        _jwtTokenService = jwtTokenService;
    }

    public (string AccessToken, string RefreshToken) SignIn(
        Guid userId,
        string email,
        string role,
        string password,
        string storedHash)
    {
        if (!_passwordHasher.VerifyPassword(password, storedHash))
        {
            throw new UnauthorizedAccessException("Invalid credentials.");
        }

        return _jwtTokenService.GenerateTokens(userId, email, role);
    }
}
```

## Notes

- `Jwt:SecretKey` must be at least `32` characters long.
- The package registers JWT bearer authentication, but your app still needs `UseAuthentication()` and `UseAuthorization()`.
- Refresh tokens are emitted as signed JWTs and can be hashed before persistence.
