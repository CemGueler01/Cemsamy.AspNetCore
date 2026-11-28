# Cemsamy.AspNetCore.TokenRevocationKit

`Cemsamy.AspNetCore.TokenRevocationKit` provides production-hardened token revocation and blacklist enforcement for ASP.NET Core JWT APIs across single-node (`InMemory`), distributed (`Redis`), and two-tier (`Hybrid`) deployments.

## Target

- `.NET 10 LTS` (`net10.0`)
- Namespace: `Cemsamy.AspNetCore.TokenRevocationKit`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.TokenRevocationKit --version 2.0.0
```

## Key Features (v2.0.0)

- **Fail-Closed by Default (`TokenRevocationFailureMode.FailClosed`)**:
  - When Redis is unavailable, `IsBlacklistedAsync` treats tokens as revoked (`true`) and `BlacklistTokenAsync` throws `TokenRevocationStoreException` so logout failures cannot cause cross-node split-brain.
  - Configurable via `TokenRevocationFailureMode` (`FailClosed`, `FailOpen`, `Throw`).
- **Direct `StackExchange.Redis` Integration (`ITokenRevocationRedisStore`)**:
  - Never hijacks or mutates the host application's `IDistributedCache`.
  - Properly disposes kit-owned `IConnectionMultiplexer` instances while preserving host-provided multiplexers when `UseExistingConnectionMultiplexer = true`.
  - Kit-owned Redis connections default `AbortOnConnectFail = false` (unless explicitly overridden in `RedisConnectionString`) so transient startup outages do not crash host startup or poison the singleton connection and instead follow `FailureMode`.
  - Stores 8-byte UTC expiration timestamps with atomic Lua monotonic TTL extension (`max(existing, new)`).
- **Bounded Memory & Zero-TOCTOU Sweeps (`InMemoryTokenBlacklistService`)**:
  - Enforces `MaxInMemoryEntries` (`TokenRevocationCapacityExceededException`), uses throttled periodic sweeps via `Interlocked`, and removes expired entries atomically using `KeyValuePair` CAS semantics.
- **Hybrid L1/L2 Caching (`HybridTokenBlacklistService`)**:
  - Backfills L1 on positive L2 hits (capped at `HybridL1MaxTtl`), never negative-caches `false` in L1, and propagates L2 write failures according to `FailureMode`.
- **Zero Plaintext Token Persistence or Logging**:
  - Computes a single unified `KeyPrefix` + lowercase SHA-256 or HMAC-SHA256 (`HashKey`) digest once per call using `SHA256.HashData` / `HMACSHA256.HashData`.
- **Post-Authentication Middleware (`UseTokenRevocation`)**:
  - Short-circuits unauthenticated or malformed requests with zero store lookups, checks `jti` or bearer token, and emits RFC 6750 `401 Unauthorized` (`WWW-Authenticate: Bearer error="invalid_token"`) or `503 Service Unavailable` on `TokenRevocationStoreException`.

## Configuration

```json
{
  "TokenRevocation": {
    "Provider": "Hybrid",
    "FailureMode": "FailClosed",
    "RedisConnectionString": "localhost:6379",
    "UseExistingConnectionMultiplexer": false,
    "KeyPrefix": "token-revocation:blacklist:",
    "MaxInMemoryEntries": 100000,
    "InMemoryCleanupInterval": "00:01:00",
    "MaxEntryTtl": "30.00:00:00",
    "ClockSkewBuffer": "00:00:00",
    "HybridL1MaxTtl": "00:15:00"
  }
}
```

## Program.cs

```csharp
using Cemsamy.AspNetCore.TokenRevocationKit;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization();
builder.Services.AddTokenRevocationKit(builder.Configuration);

var app = builder.Build();

app.UseAuthentication();
app.UseTokenRevocation();
app.UseAuthorization();
app.MapControllers();

app.Run();
```

## Logout / Revocation Usage

```csharp
public sealed class LogoutService(ITokenBlacklistService tokenBlacklistService)
{
    public Task LogoutByJtiAsync(
        string jti,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken)
    {
        // Safely ignores tokens whose expiration timestamp is already in the past
        return tokenBlacklistService.BlacklistTokenAsync(jti, expiresAt, cancellationToken);
    }
}
```
