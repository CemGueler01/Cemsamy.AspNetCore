# Cemsamy.AspNetCore.RateLimitingPolicyPack

`Cemsamy.AspNetCore.RateLimitingPolicyPack` provides production-hardened ASP.NET Core rate-limiting policies with subnet-aware IP/user partitioning, bounded partition cardinality protection, and RFC 9457 `application/problem+json` `429` responses.

## Target

- `.NET 10 LTS`
- Namespace: `Cemsamy.AspNetCore.RateLimitingPolicyPack`

## Install

```bash
dotnet add package Cemsamy.AspNetCore.RateLimitingPolicyPack
```

## Public API

- `services.AddRateLimitingPolicyPack()`
- `services.AddRateLimitingPolicyPack(options => { ... })`
- `services.AddRateLimitingPolicyPack(configuration, sectionName = RateLimitingPolicyPackOptions.SectionName, configure: ...)`
- `app.UseRateLimitingPolicyPack()`
- `RateLimitingPolicyNames.Auth` (`"auth"`)
- `RateLimitingPolicyNames.PasswordReset` (`"password-reset"`)
- `RateLimitingPolicyNames.Api` (`"api"`)
- `RateLimitingPolicyPackOptions`, `RateLimitingPolicyPackOptionsValidator`

## Reverse Proxy & Middleware Ordering (Important)

This package **never** reads raw `X-Forwarded-For`, `X-Real-IP`, or `X-User-Id` headers directly. Partitioning relies strictly on `HttpContext.Connection.RemoteIpAddress` and verified authenticated `HttpContext.User` claims (`IsAuthenticated == true`).

When running behind a reverse proxy or load balancer, configure ASP.NET Core's `ForwardedHeadersOptions` with explicit `KnownProxies` or `KnownNetworks` and place `UseForwardedHeaders()` **first**, followed by the exact middleware order below:

```csharp
using System.Net;
using Cemsamy.AspNetCore.RateLimitingPolicyPack;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownProxies.Add(IPAddress.Parse("10.0.0.10")); // Replace with your trusted proxy IP(s)
});

builder.Services.AddProblemDetails();
builder.Services.AddControllers();
builder.Services.AddRateLimitingPolicyPack(builder.Configuration);

var app = builder.Build();

app.UseForwardedHeaders();
app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseRateLimitingPolicyPack();
app.UseAuthorization();

app.MapControllers();
app.Run();
```

Why this order matters:
1. `UseForwardedHeaders()` rewrites `Connection.RemoteIpAddress` only from trusted `KnownProxies` / `KnownNetworks`.
2. `UseRouting()` resolves the target `Endpoint` so `GlobalLimiter` can act as a true fallback when `BypassWhenEndpointHasPolicy` is `true`.
3. `UseCors()` + `BypassCorsPreflight = true` prevents CORS `OPTIONS` preflights from being throttled.
4. `UseAuthentication()` populates verified `HttpContext.User` claims before `AuthenticatedUserOrIp` partitioning evaluates.

## Default Policies

- `RateLimitingPolicyNames.Auth` (`"auth"`): `10` requests / `1 minute` (sliding window, `4` segments, `QueueLimit = 0`, `ClientIp`)
- `RateLimitingPolicyNames.PasswordReset` (`"password-reset"`): `5` requests / `5 minutes` (sliding window, `5` segments, `QueueLimit = 0`, `ClientIp`)
- `RateLimitingPolicyNames.Api` (`"api"`): `100` requests / `1 minute` (sliding window, `4` segments, `QueueLimit = 0`, `AuthenticatedUserOrIp`)
- `Global`: `60` requests / `1 minute` true fallback (`BypassWhenEndpointHasPolicy = true`, `BypassCorsPreflight = true`, `ExcludedPaths = ["/health", "/healthz", "/ready", "/live"]`)

## Partitioning & DoS Hardening

- **IPv4-mapped IPv6 normalization**: `::ffff:a.b.c.d` is unwrapped via `MapToIPv4()` before subnet masking so distinct IPv4 clients do not collapse into a single IPv6 `/64` bucket.
- **IPv6 `/64` subnet masking & `ScopeId` stripping**: prevents trivial IPv6 address-rotation bypasses within a `/64` allocation and strips interface `ScopeId`.
- **Namespaced partition keys**: keys are strictly prefixed (`ip:v4:...`, `ip:v6:...`, `user:...`, `custom:...`, `fallback:unknown`, `overflow:shared`) to prevent cross-namespace collisions.
- **Bounded partition cardinality**: `MaxTrackedPartitionsPerPolicy` (default `10,000`) bounds per-policy memory growth; unseen keys beyond the cap route to `overflow:shared`.
- **Single-node in-memory disclaimer**: ASP.NET Core's built-in rate limiters store counters in process memory on each node. For multi-node deployments requiring global cluster-wide quotas, enforce limits at an API gateway or use a distributed backing store.

## Minimal Usage

```csharp
app.MapPost("/auth/login", LoginHandler)
   .RequireRateLimiting(RateLimitingPolicyNames.Auth);
```

## RFC 9457 `429` Response

Rejected requests emit `Status: 429`, `Content-Type: application/problem+json`, `Cache-Control: no-store`, and matching integer `Retry-After` header and `retryAfterSeconds` extension (when `RetryAfter` metadata or `DefaultRetryAfter` is present):

```json
{
  "type": "https://tools.ietf.org/html/rfc6585#section-4",
  "title": "Too Many Requests",
  "status": 429,
  "detail": "Rate limit exceeded. Please try again later.",
  "instance": "/auth/login",
  "traceId": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
  "retryAfterSeconds": 15
}
```
