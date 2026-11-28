# Changelog

All notable changes to `Cemsamy.AspNetCore` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-11-28

Production hardening release across all 5 packages targeting `.NET 10 LTS` (`net10.0`), adding unified `IValidateOptions<T>` + `ValidateOnStart()` startup validation, comprehensive xUnit and ASP.NET Core `TestServer` test suites, SourceLink and XML documentation packages, and gated CI/CD pipelines.

### Breaking Changes

- **Suite-Wide Packaging & Build**
  - Unified all 5 packages to version `2.0.0` via root `Directory.Build.props` (`TreatWarningsAsErrors`, `EnableNETAnalyzers`, `EnforceCodeStyleInBuild`, full XML documentation without `CS1591` suppression, and `.snupkg` symbols).
- **`Cemsamy.AspNetCore.ApiShieldPack`**
  - `AddApiShieldPack` drops the mandatory `IHostEnvironment` parameter (`IHostEnvironment` is resolved from DI); new overloads accept `(IConfiguration, Action<ApiShieldPackOptions>?)` and `(Action<ApiShieldPackOptions>?)`.
  - `ApiShieldCompressionOptions.EnableForHttps` defaults to `false` (was `true`) to mitigate BREACH side-channel attacks; HTTPS compression requires explicit opt-in.
  - `ApiShieldCorsOptions.AllowCredentials` defaults to `false` across all environments (was forced `true` outside `Development`), and explicit `AllowedOrigins` are honored in `Development` as well. Startup validation rejects `"*"` with `AllowCredentials`, mixed `"*"` and explicit origins, trailing slashes/paths, and malformed URIs.
  - `X-XSS-Protection` defaults to `"0"` (was `"1; mode=block"`), and `SecurityHeadersMiddleware` applies headers in `HttpResponse.OnStarting` so endpoint `Cache-Control` / `[ResponseCache]` overrides are preserved.
  - `Cross-Origin-Resource-Policy` (`same-origin` default, configurable to `same-site`, `cross-origin`, or `null`) and `X-Permitted-Cross-Domain-Policies` (`none` default) are configurable; `X-Powered-By` is stripped by default.
  - Validation `ProblemDetails.Type` changes from `urn:cemsamy:api-shield-pack:validation-error` to RFC 9110 (`https://tools.ietf.org/html/rfc9110#section-15.5.1`), `traceId` emits `Activity.Current?.Id ?? httpContext.TraceIdentifier`, and `instance` includes `Request.PathBase`.
  - `UseHsts()` is enabled outside `Development` by default, and Development tool CSP matching uses strict `PathString.StartsWithSegments` boundaries instead of prefix string checks.
- **`Cemsamy.AspNetCore.JwtSecurityCore`**
  - Removed insecure default placeholder values for `JwtSecurityOptions.SecretKey`, `Issuer`, and `Audience`; startup validation fails fast via `ValidateOnStart()` if unconfigured or weak.
  - Replaced `IJwtTokenService.ValidateToken` and unsafe `ExtractUserIdFromRefreshToken` (which previously skipped lifetime validation) with `ValidateAccessTokenAsync` and lifetime-enforced `ValidateRefreshTokenAsync` returning `JwtTokenValidationResult`, and updated token generation to return `JwtTokenPair`.
  - Enforces explicit token types (`at+jwt` for access tokens, `rt+jwt` for refresh tokens) and derives a separate refresh signing key via `HKDF-SHA256` when `RefreshTokenSecretKey` is not explicitly configured.
  - `IPasswordHasher.VerifyPassword` returns `PasswordVerificationResult` (`Failed`, `Success`, `SuccessRehashNeeded`) instead of `bool`, and returns `Failed` (never throws) on malformed, unsupported, or oversized PHC inputs; adds `HashPasswordAsync` and `VerifyPasswordAsync`.
  - `JwtSecurityOptions.AccessTokenExpirationMinutes` defaults to `15` (was `60`), `ClockSkew` defaults to `30` seconds (was `TimeSpan.Zero`), `MapInboundClaims` defaults to `false`, and `JwtBearerOptions.IncludeErrorDetails` defaults to `false`.
  - `IPasswordHasher` and `IJwtTokenService` are registered as `Singleton` (was `Scoped`).
- **`Cemsamy.AspNetCore.TokenRevocationKit`**
  - Default `TokenRevocationOptions.FailureMode` changes from silent fail-open to `TokenRevocationFailureMode.FailClosed` (Redis errors treat tokens as revoked on reads and throw `TokenRevocationStoreException` on writes).
  - Consolidated `RedisInstanceName` and `CacheKeyPrefix` into a single `TokenRevocationOptions.KeyPrefix` (`"token-revocation:blacklist:"`) and changed Redis key/value format to single-prefix lowercase hex digests with 8-byte UTC expiry timestamps.
  - Replaced unkeyed host `IDistributedCache` hijacking with direct `StackExchange.Redis` integration via `ITokenRevocationRedisStore` / `StackExchangeRedisRevocationStore` (never mutates host `IDistributedCache`).
  - `ITokenBlacklistService` adds `BlacklistTokenAsync(string token, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)`, and service constructors inject `TimeProvider` and `ITokenRevocationRedisStore`.
- **`Cemsamy.AspNetCore.RateLimitingPolicyPack`**
  - `429` responses change from custom `application/json` payloads to RFC 9457 `application/problem+json` (`https://tools.ietf.org/html/rfc6585#section-4`) with `Cache-Control: no-store`.
  - `Retry-After` header and `retryAfterSeconds` body field use a consistent integer ceiling `>= 1` and are omitted when lease metadata is absent unless `DefaultRetryAfter` is configured.
  - IPv6 addresses are partitioned by `/64` subnet (configurable) instead of `/128`, IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized to IPv4 before subnet masking, `Api` policy partitions by authenticated user or IP (`AuthenticatedUserOrIp`), and missing client IP fallback keys use namespaced `fallback:unknown`.
  - `GlobalLimiter` acts as a true fallback (`BypassWhenEndpointHasPolicy = true`) and bypasses CORS preflights and configured health paths (`/health`, `/healthz`, `/ready`, `/live`) by default.
- **`Cemsamy.AspNetCore.ResilientHttpClientPack`**
  - Non-idempotent HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) are no longer retried by default; retries require RFC 9110 safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`), a non-empty `Idempotency-Key` header (under `RetrySafetyMode.SafeMethodsOrIdempotencyKey`), `ResilientHttpRequestOptions.AllowRetryKey`, or explicit `RetrySafetyMode.AllMethods`.
  - `SocketsHttpHandler.UseCookies` defaults to `false` (prevents cross-tenant cookie leakage), `AllowAutoRedirect` defaults to `false` (prevents secret header leakage on `3xx` redirects), and `AutomaticDecompression` defaults to `GZip | Deflate | Brotli`.
  - `ExternalAuth` uses the `FastFail` profile (`10s` total timeout, `3s` attempt timeout, `SafeMethodsOnly`), and `ReplaceExistingResilienceHandlers = true` clears prior resilience handlers by default to prevent multiplicative retry stacking.
  - Removed the unnecessary `Microsoft.AspNetCore.App` framework reference so the package works in Worker and console hosts.

### Security

- **BREACH & Header Hardening (`ApiShieldPack`)**: Disabled `EnableForHttps` compression by default, switched `X-XSS-Protection` to `"0"`, stripped `X-Powered-By`, added `X-Permitted-Cross-Domain-Policies: none`, fixed `/swagger`-style path prefix bypass using `PathString.StartsWithSegments`, and moved header injection to `OnStarting` before `UseCors()` so preflight responses carry security headers.
- **JWT & Argon2id Defense (`JwtSecurityCore`)**: Pinned `ValidAlgorithms`, `RequireSignedTokens`, `RequireExpirationTime`, and `ValidTypes` (`at+jwt` / `rt+jwt`) via `JsonWebTokenHandler`; enforced UTF-8 byte lengths, entropy/placeholder checks, and `HKDF-SHA256` refresh key separation; added `SemaphoreSlim` concurrency bounds, strict PHC pre-parsing before allocation, `argon2id` + `v=19` enforcement, `CryptographicOperations.FixedTimeEquals`, `CryptographicOperations.ZeroMemory`, and NIST SP 800-63B password handling.
- **Fail-Closed Revocation & Plaintext Isolation (`TokenRevocationKit`)**: Defaulted Redis/Hybrid failures to `FailClosed`, propagated write errors to prevent split-brain logout acceptance, added optional `HMAC-SHA256` (`HashKey`) digest support, prevented plaintext token logging, and introduced post-auth `UseTokenRevocation()` middleware emitting RFC 6750 `WWW-Authenticate: Bearer` challenges.
- **Anti-Spoofing & DoS Protection (`RateLimitingPolicyPack`)**: Partitioning ignores raw `X-Forwarded-For`, `X-Real-IP`, and `X-User-Id` headers, relying strictly on `Connection.RemoteIpAddress` and authenticated `HttpContext.User` claims; added IPv6 `/64` subnet normalization, `ScopeId` stripping, `MaxTrackedPartitionsPerPolicy` (`10,000`) overflow bounding, and `QueueLimit = 0` defaults.
- **Outbound HTTP Isolation (`ResilientHttpClientPack`)**: Disabled shared cookies and automatic redirects by default, enforced idempotency-safe retry checks (including exception outcomes where `Outcome.Result` is `null`), capped `MaxRetryAfterDelay`, and added sensitive header log redaction (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, plus `AdditionalRedactedHeaders`).

### Added

- **Solution-Wide Testing & Verification**: Added 5 xUnit and ASP.NET Core `TestServer` test projects under `tests/` and deterministic `FakeTimeProvider` tests covering unit, concurrency, fault-injection, and negative security cases.
- **CI/CD & Packaging**: Added `.github/workflows/ci.yml` (`restore`, `build`, `test`, `pack`, and `scripts/verify_v2_hardening.py --all`), `Microsoft.SourceLink.GitHub` with embedded untrackable sources and `.snupkg` symbol packages, and `CHANGELOG.md`.
- **`ApiShieldPack`**: Added `ApiShieldPackOptions`, `ApiShieldPackDefaults`, `ApiShieldPackOptionsValidator`, `SecurityHeadersMiddleware`, `AddProblemDetails()` Minimal API integration, HSTS configuration (`ApiShieldHstsOptions`), and opt-in `ApiShieldForwardedHeadersOptions`.
- **`JwtSecurityCore`**: Added `Argon2Options`, `Argon2OptionsValidator`, `JwtSecurityOptionsValidator`, `JwtValidationKey`, `JwtTokenPair`, `JwtTokenValidationResult`, `PasswordVerificationResult`, `SigningKeyId`/`PreviousSigningKeys` key rotation, `VerifyRefreshTokenHash`, and `Action<JwtBearerOptions>` registration hooks.
- **`TokenRevocationKit`**: Added `TokenRevocationFailureMode`, `TokenRevocationStoreException`, `TokenRevocationCapacityExceededException`, `ITokenRevocationRedisStore`, `StackExchangeRedisRevocationStore`, `UseTokenRevocation()` / `TokenRevocationMiddleware`, `ClockSkewBuffer`, `MaxEntryTtl`, `HybridL1MaxTtl`, and `HashKey` HMAC support.
- **`RateLimitingPolicyPack`**: Added `RateLimitingPolicyPackOptions`, `RateLimitingPolicyPackOptionsValidator`, `RateLimiterAlgorithm` (`SlidingWindow`, `FixedWindow`, `TokenBucket`), `PartitionKeyStrategy`, `MissingClientIpBehavior`, `CustomPartitionKeyResolver`, `OnRejectedNotification`, and `AdditionalPolicies`.
- **`ResilientHttpClientPack`**: Added `ResilientHttpClientPackOptions`, `ResilientHttpClientOptions`, `ResilientHttpClientOptionsValidator`, `ResilientHttpClientProfile` (`Standard`, `FastFail`, `BackgroundJob`), `RetrySafetyMode`, `ResilientHttpRequestOptions`, `AddToolkitResilience`, and live `IOptionsMonitor<ResilientHttpClientOptions>` support.

### Changed

- **Options & Startup Validation**: All 5 modules bind cleanly from `IConfiguration` and/or `Action<TOptions>` delegates using `IValidateOptions<T>` + `ValidateOnStart()`, `TryAddEnumerable` idempotent registration, and `TimeProvider` injection.
- **`ApiShieldPack`**: Deduplicated `AdditionalMimeTypes` (`application/problem+json`, `image/svg+xml`) and standardized `ExposedHeaders` (`X-Correlation-Id`, `X-Request-Id`, `X-Pagination`) and `PreflightMaxAge` across `Development` and production.
- **`JwtSecurityCore`**: Unified `TokenValidationParameters` creation via `JwtTokenValidationParametersFactory` backed by `IOptionsMonitor<JwtSecurityOptions>` and `JsonWebTokenHandler` (`Microsoft.IdentityModel.JsonWebTokens`).
- **`TokenRevocationKit`**: Replaced `O(N)` per-call dictionary scans with throttled periodic sweeps via `Interlocked` and atomic `KeyValuePair` `TryRemove`, added Lua monotonic TTL extension on Redis, and enabled L1 positive backfill in `HybridTokenBlacklistService`.
- **`RateLimitingPolicyPack`**: Standardized `429` responses via `IProblemDetailsService` (with `application/problem+json` fallback), `HEAD` body skipping, `Response.HasStarted` checks, and client-abort cancellation handling.
- **`ResilientHttpClientPack`**: Enforced non-destructive `ConfigurePrimaryHttpMessageHandler` (`SocketsHttpHandler` hardening) and `HttpClient.Timeout = Timeout.InfiniteTimeSpan` directly inside builder extensions.

### Fixed

- **`ApiShieldPack`**: Fixed `Cache-Control` clobbering downstream `[ResponseCache]`/`OutputCache`, missing security headers on CORS preflight `204` responses, duplicate compression providers on repeated registration, and empty `[""]` model binding error messages.
- **`JwtSecurityCore`**: Fixed duplicate `NameIdentifier`/`sub` claims, omitted `iat`/`nbf` claims, bare `catch` exception swallowing, and `Argon2.Verify` crashes on malformed hashes.
- **`TokenRevocationKit`**: Fixed double key prefixing (`token-revocation:token-revocation:...`), silent `OperationCanceledException` swallowing, TOCTOU race conditions during in-memory cleanup, and double token hashing in Hybrid mode.
- **`RateLimitingPolicyPack`**: Fixed `Retry-After` header/body rounding mismatches and `Retry-After: 0` retry storms, unnamespaced `"anonymous"` partition collisions, and `GlobalLimiter` throttling `/health` and CORS `OPTIONS`.
- **`ResilientHttpClientPack`**: Fixed `BaseAddress` and HTTP method guidance in `ExternalAuth` documentation, `SocketsHttpHandler` infinite connect timeout, and duplicate handler retry amplification.

### Migration Guide (1.0.0 -> 2.0.0)

#### 1. `Cemsamy.AspNetCore.ApiShieldPack`

1. Remove the `IHostEnvironment` argument from `AddApiShieldPack`:
   ```csharp
   // v1.0.0
   builder.Services.AddApiShieldPack(builder.Configuration, builder.Environment);

   // v2.0.0
   builder.Services.AddApiShieldPack(builder.Configuration);
   ```
2. If your API requires HTTPS response compression and your responses contain no user-controlled secrets alongside sensitive data, opt in explicitly:
   ```json
   "ApiShield": {
     "Compression": { "EnableForHttps": true }
   }
   ```
3. If your browser clients send cookies or credentials cross-origin, explicitly enable `Cors.AllowCredentials = true` alongside explicit non-wildcard `https://` `AllowedOrigins` (without trailing slashes).
4. If external clients embed your API responses cross-origin (for example, images or downloads), set `ApiShield:SecurityHeaders:CrossOriginResourcePolicy` to `"cross-origin"` or `null`.

#### 2. `Cemsamy.AspNetCore.JwtSecurityCore`

1. Provide non-placeholder `Jwt:SecretKey` (at least 32 UTF-8 bytes for `HS256`), `Jwt:Issuer`, and `Jwt:Audience` in configuration or secrets; startup will now throw `OptionsValidationException` if omitted.
2. Update `IJwtTokenService` callers for the new record-based, async, lifetime-enforced API:
   ```csharp
   // v1.0.0
   var (accessToken, refreshToken) = jwtTokenService.GenerateTokens(userId, email, role);
   var userIdFromRefresh = jwtTokenService.ExtractUserIdFromRefreshToken(refreshToken);

   // v2.0.0
   JwtTokenPair tokens = jwtTokenService.GenerateTokens(userId, email, role);
   JwtTokenValidationResult refreshResult = await jwtTokenService.ValidateRefreshTokenAsync(refreshToken, cancellationToken);
   if (!refreshResult.IsValid || refreshResult.UserId is null)
   {
       return Results.Unauthorized();
   }
   ```
3. Update `IPasswordHasher.VerifyPassword` callers to handle `PasswordVerificationResult`:
   ```csharp
   // v1.0.0
   if (!passwordHasher.VerifyPassword(password, storedHash)) { ... }

   // v2.0.0
   var result = await passwordHasher.VerifyPasswordAsync(password, storedHash, cancellationToken);
   if (result == PasswordVerificationResult.Failed) { ... }
   if (result == PasswordVerificationResult.SuccessRehashNeeded)
   {
       var upgradedHash = await passwordHasher.HashPasswordAsync(password, cancellationToken);
       // Persist upgradedHash
   }
   ```
4. Note that `JwtSecurityOptions.MapInboundClaims` now defaults to `false`; read the user identifier from the `sub` claim (or set `MapInboundClaims = true` if legacy claim mapping is required).

#### 3. `Cemsamy.AspNetCore.TokenRevocationKit`

1. Replace `RedisInstanceName` and `CacheKeyPrefix` in configuration with a single `KeyPrefix` (`"token-revocation:blacklist:"` by default), and remove any expectation that `AddTokenRevocationKit` reads from or configures host `IDistributedCache`:
   ```json
   "TokenRevocation": {
     "Provider": "Hybrid",
     "FailureMode": "FailClosed",
     "RedisConnectionString": "localhost:6379",
     "KeyPrefix": "token-revocation:blacklist:"
   }
   ```
2. Replace custom manual JWT revocation middleware with `app.UseTokenRevocation()` placed after `app.UseAuthentication()` and before `app.UseAuthorization()`.
3. Expect `BlacklistTokenAsync` to throw `TokenRevocationStoreException` and `IsBlacklistedAsync` to return `true` during Redis outages under the default `TokenRevocationFailureMode.FailClosed`. Only configure `FailOpen` if availability strictly outweighs token revocation guarantees.
4. Prefer passing `DateTimeOffset expiresAt` to `BlacklistTokenAsync(tokenOrJti, expiresAt, cancellationToken)` during logout so already-expired tokens are safely ignored.

#### 4. `Cemsamy.AspNetCore.RateLimitingPolicyPack`

1. If running behind a reverse proxy, configure ASP.NET Core `ForwardedHeadersOptions` with explicit `KnownProxies` / `KnownNetworks` and ensure middleware ordering is `UseForwardedHeaders()` -> `UseRouting()` -> `UseCors()` -> `UseAuthentication()` -> `UseRateLimitingPolicyPack()` -> `UseAuthorization()`.
2. Update any client error handlers parsing HTTP `429` JSON payloads to consume RFC 9457 `application/problem+json` fields (`type`, `title`, `status`, `detail`, `instance`, `traceId`, `retryAfterSeconds`).
3. If your API requires global aggregate limits even on endpoints with named policies, set `RateLimitingPolicyPack:Global:BypassWhenEndpointHasPolicy = false`.

#### 5. `Cemsamy.AspNetCore.ResilientHttpClientPack`

1. Non-idempotent requests (`POST`, `PUT`, `PATCH`, `DELETE`) are no longer retried automatically. For idempotent mutations, send an `Idempotency-Key` header (`ResilientHttpRequestOptions.DefaultIdempotencyKeyHeaderName`), set `request.Options.Set(ResilientHttpRequestOptions.AllowRetryKey, true)`, or configure `RetrySafetyMode.AllMethods` explicitly where safe.
2. Configure `BaseAddress` for `ExternalAuth` and `ExternalApi` via `ResilientHttpClientPackOptions` or `appsettings.json`, and handle `3xx` redirects or cookies explicitly if an integration specifically depends on them (`Transport.AllowAutoRedirect` / `Transport.UseCookies`).
3. If calling `AddToolkitResilience(...)` on custom `IHttpClientBuilder` pipelines that previously relied on `AddStandardResilienceHandler()`, replace `AddStandardResilienceHandler()` with `AddToolkitResilience(...)` or `AddToolkitStandardResilience(...)`.

## [1.0.0] - 2026-03-01

Initial release of the 5-package `Cemsamy.AspNetCore` suite for `.NET 10`:

- `Cemsamy.AspNetCore.JwtSecurityCore`: JWT access/refresh token issuance and Argon2id password hashing.
- `Cemsamy.AspNetCore.TokenRevocationKit`: In-memory, Redis, and hybrid token blacklist services.
- `Cemsamy.AspNetCore.ApiShieldPack`: Baseline response compression, CORS, security headers, and validation problem responses.
- `Cemsamy.AspNetCore.RateLimitingPolicyPack`: Predefined `auth`, `password-reset`, `api`, and global rate-limiting policies.
- `Cemsamy.AspNetCore.ResilientHttpClientPack`: Named `ExternalAuth` and `ExternalApi` HTTP clients and resilience builder extensions.
