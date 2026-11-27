# `Cemsamy.AspNetCore` v2.0.0 — Production Hardening Specification (`ISpecContract`)

- **Baseline Version:** `1.0.0` (commit `7746070`)
- **Target Version:** `2.0.0` (unified semantic version across all 5 NuGet packages)
- **Target Runtime:** `.NET 10 LTS` (`net10.0`)
- **Feature Branch:** `feat/v2-production-hardening`
- **Status:** Phase A Frozen Specification (**READ-ONLY during Phase B**)
- **Machine-Readable Contract:** `docs/specs/v2_hardening_contracts.json`
- **Verification Oracle (`IOracle`):** `scripts/verify_v2_hardening.py`

---

## 0. Executive Summary & `IWorkGraph` Classification

A forensic read-only audit of all 5 library modules under `src/`, the solution/build configuration, and GitHub Actions workflows identified **23 CRITICAL**, **38 MAJOR**, and **21 MINOR** findings across security, concurrency, memory safety, HTTP standards compliance, configurability, packaging, and CI/CD.

Phase B executes as a **Hybrid `IWorkGraph` (Type A Sequential Foundation/Gate + Type B Isolated Module Nodes)**:

| Etappe | Type | Scope | Allowed Write Paths | Verification Gate |
| --- | --- | --- | --- | --- |
| **0** | Type A | Foundation (Build, Packaging, Test Scaffolding) | `Directory.Build.props`, `Directory.Packages.props`, `Cemsamy.AspNetCore.sln`, `src/*/*.csproj`, `tests/Directory.Build.props`, `tests/Cemsamy.AspNetCore.*.Tests/*.csproj` | `--gate 0 --with-tests` |
| **1** | Type B | `Cemsamy.AspNetCore.ApiShieldPack` | `src/Cemsamy.AspNetCore.ApiShieldPack/**`, `tests/Cemsamy.AspNetCore.ApiShieldPack.Tests/**` | `--gate 1 --with-tests` |
| **2** | Type B | `Cemsamy.AspNetCore.JwtSecurityCore` | `src/Cemsamy.AspNetCore.JwtSecurityCore/**`, `tests/Cemsamy.AspNetCore.JwtSecurityCore.Tests/**` | `--gate 2 --with-tests` |
| **3** | Type B | `Cemsamy.AspNetCore.TokenRevocationKit` | `src/Cemsamy.AspNetCore.TokenRevocationKit/**`, `tests/Cemsamy.AspNetCore.TokenRevocationKit.Tests/**` | `--gate 3 --with-tests` |
| **4** | Type B | `Cemsamy.AspNetCore.RateLimitingPolicyPack` | `src/Cemsamy.AspNetCore.RateLimitingPolicyPack/**`, `tests/Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests/**` | `--gate 4 --with-tests` |
| **5** | Type B | `Cemsamy.AspNetCore.ResilientHttpClientPack` | `src/Cemsamy.AspNetCore.ResilientHttpClientPack/**`, `tests/Cemsamy.AspNetCore.ResilientHttpClientPack.Tests/**` | `--gate 5 --with-tests` |
| **6** | Type A | Release Docs, `CHANGELOG.md` & CI/CD Hardening | `README.md`, `CHANGELOG.md`, `.github/workflows/ci.yml`, `.github/workflows/publish.yml` | `--all --with-tests` |

---

## 1. Repository, Packaging & CI/CD Audit (Etappe 0 & Etappe 6)

### 1.1 Forensic Findings

| ID | Severity | Location | Finding |
| --- | --- | --- | --- |
| `REPO-C01` | **CRITICAL** | `Cemsamy.AspNetCore.sln:L1-L99` | Zero test projects exist in the repository or solution (`tests/` directory is completely absent). |
| `REPO-C02` | **CRITICAL** | `.github/workflows/publish.yml:L34-L74` | Release workflow builds, packs, and pushes directly to NuGet.org with **zero `dotnet test` execution**. No PR/push CI workflow (`.github/workflows/ci.yml`) exists at all. |
| `REPO-M01` | **MAJOR** | `Directory.Build.props:L1-L20` | Missing `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<EnableNETAnalyzers>true</EnableNETAnalyzers>`, `<AnalysisLevel>latest-recommended</AnalysisLevel>`, and `<EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>`. |
| `REPO-M02` | **MAJOR** | `Directory.Build.props:L12,L18` | `<GenerateDocumentationFile>true</GenerateDocumentationFile>` is undermined by global `<NoWarn>$(NoWarn);CS1591</NoWarn>`, shipping `.xml` doc files with zero public API summaries. |
| `REPO-M03` | **MAJOR** | `Directory.Build.props:L10,L13-L16`, `Directory.Packages.props:L6-L11` | `<PublishRepositoryUrl>true</PublishRepositoryUrl>` is set without `<EmbedUntrackedSources>true</EmbedUntrackedSources>` or `Microsoft.SourceLink.GitHub` package reference for full SourceLink embedding. |
| `REPO-M04` | **MAJOR** | `.github/workflows/publish.yml:L37-L52` | `Build` runs without `-p:Version="$PACKAGE_VERSION"` while `Pack` passes `--no-build -p:PackageVersion="$PACKAGE_VERSION"`, leaving embedded assembly `InformationalVersion`/`FileVersion` stuck at `1.0.0`. Also lacks minimal `permissions: contents: read`. |
| `REPO-M05` | **MAJOR** | `src/*/*.csproj:L7` (all 5 projects) | `<Version>1.0.0</Version>` is duplicated across all 5 `.csproj` files instead of centralized in `Directory.Build.props` (`<Version>2.0.0</Version>`), risking version drift. |
| `REPO-m01` | **MINOR** | Repo root | `CHANGELOG.md` is missing; root `README.md:L37` hardcodes `current launch version: 1.0.0`. |

### 1.2 Target Foundation & CI Design (Etappe 0 & Etappe 6)

- **`Directory.Build.props` (Etappe 0):**
  - Centralize `<Version>2.0.0</Version>` (remove per-`.csproj` `<Version>1.0.0</Version>` tags in `src/*/*.csproj`).
  - Enable `<TargetFramework>net10.0</TargetFramework>`, `<Nullable>enable</Nullable>`, `<ImplicitUsings>enable</ImplicitUsings>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<EnableNETAnalyzers>true</EnableNETAnalyzers>`, `<AnalysisLevel>latest-recommended</AnalysisLevel>`, `<EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>`, `<GenerateDocumentationFile>true</GenerateDocumentationFile>`, `<Deterministic>true</Deterministic>`, `<ContinuousIntegrationBuild Condition="'$(CI)' == 'true'">true</ContinuousIntegrationBuild>`, `<PublishRepositoryUrl>true</PublishRepositoryUrl>`, `<EmbedUntrackedSources>true</EmbedUntrackedSources>`, `<IncludeSymbols>true</IncludeSymbols>`, `<SymbolPackageFormat>snupkg</SymbolPackageFormat>`.
  - **Remove** `<NoWarn>$(NoWarn);CS1591</NoWarn>` completely from root `Directory.Build.props`.
  - Reference `<PackageReference Include="Microsoft.SourceLink.GitHub" PrivateAssets="All" Condition="'$(IsPackable)' != 'false'" />`.
- **`Directory.Packages.props` (Etappe 0):**
  - Retain existing `.NET 10` package pins (`Isopoh.Cryptography.Argon2`, `Microsoft.AspNetCore.Authentication.JwtBearer`, `Microsoft.Extensions.Caching.StackExchangeRedis`, `Microsoft.Extensions.Http.Resilience`) and add centralized versions for `Microsoft.SourceLink.GitHub`, `StackExchange.Redis`, `Microsoft.NET.Test.Sdk`, `xunit`, `xunit.runner.visualstudio`, `coverlet.collector`, `Microsoft.AspNetCore.TestHost`, and `Microsoft.Extensions.TimeProvider.Testing`.
- **`tests/Directory.Build.props` & Solution Scaffolding (Etappe 0):**
  - Configure `<IsPackable>false</IsPackable>`, `<GenerateDocumentationFile>false</GenerateDocumentationFile>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, and test-only `<NoWarn>$(NoWarn);CS1591;CA1707;CA2007</NoWarn>`.
  - Add solution folder `tests` and 5 test projects (`tests/Cemsamy.AspNetCore.<Module>.Tests/Cemsamy.AspNetCore.<Module>.Tests.csproj`) to `Cemsamy.AspNetCore.sln`.
- **CI/CD Hardening (Etappe 6):**
  - Create `.github/workflows/ci.yml` triggered on `push` (`main`, `feat/**`) and `pull_request`: `permissions: contents: read`, `dotnet restore`, `dotnet build -c Release --no-restore`, `dotnet test -c Release --no-build`, `dotnet pack -c Release --no-build`, and `python3 scripts/verify_v2_hardening.py --all`.
  - Harden `.github/workflows/publish.yml`: add `permissions: contents: read`, pass `-p:Version="$PACKAGE_VERSION"` to `dotnet build`, insert mandatory `dotnet test Cemsamy.AspNetCore.sln -c Release --no-build` BEFORE `Pack` and `Push packages`, and run `python3 scripts/verify_v2_hardening.py --all` before publishing.
  - Create root `CHANGELOG.md` (Keep a Changelog format: `[2.0.0]` with `Breaking Changes`, `Security`, `Added`, `Changed`, `Fixed`, and full `1.0.0 -> 2.0.0` Migration Guide, plus `[1.0.0]`) and update root `README.md` to `2.0.0`.

---

## 2. Module 1 — `Cemsamy.AspNetCore.ApiShieldPack` (Etappe 1)

### 2.1 Forensic Findings

| ID | Severity | Location | Finding |
| --- | --- | --- | --- |
| `ASP-C01` | **CRITICAL** | `ApiShieldPackServiceCollectionExtensions.cs:L37` | Unconditional `options.EnableForHttps = true` exposes consumers to **BREACH** (CVE-2013-3587) compression side-channel attacks. |
| `ASP-C02` | **CRITICAL** | `ApiShieldPackApplicationBuilderExtensions.cs:L21-L43` | `Cache-Control` check `!headers.ContainsKey("Cache-Control")` runs **before `await next()`** when headers are empty, unconditionally clobbering downstream `[ResponseCache]`/`OutputCache`/endpoint headers. |
| `ASP-C03` | **CRITICAL** | `ApiShieldPackApplicationBuilderExtensions.cs:L28` | Sets deprecated and hazardous `X-XSS-Protection: 1; mode=block` (OWASP recommends `"0"` or omitting). |
| `ASP-C04` | **CRITICAL** | `ApiShieldPackServiceCollectionExtensions.cs:L65-L73,L89-L95` | CORS forces `AllowCredentials()` without validating `AllowedOrigins`; `"*"` + `AllowCredentials()` crashes lazily at runtime, and trailing slashes/paths/malformed URIs silently break CORS. |
| `ASP-C05` | **CRITICAL** | `ApiShieldPackApplicationBuilderExtensions.cs:L33` | Unconfigurable `Cross-Origin-Resource-Policy: same-origin` breaks legitimate cross-origin `no-cors` resource loads (images/downloads/embeds) with no opt-out. |
| `ASP-M01` | **MAJOR** | `ApiShieldPackApplicationBuilderExtensions.cs:L24,L63-L69` | Per-request heap allocation `context.Request.Path.Value?.ToLowerInvariant()` AND prefix bypass bug `StartsWith("/swagger")` matching `/swagger-other`, `/scalar-api`, `/hangfire-webhook`. |
| `ASP-M02` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs:L17-L31,L65-L73` | Missing `ApiShieldPackOptions` + `IValidateOptions<T>` + `ValidateOnStart()`; throws synchronously during registration instead of composable options pipeline. |
| `ASP-M03` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs:L79-L95` | Dev vs. Prod CORS behavioral break: Dev ignores configured `AllowedOrigins`, omits `AllowCredentials()` and `X-Pagination`, and omits `PreflightMaxAge`; Prod forces `AllowCredentials()`. |
| `ASP-M04` | **MAJOR** | `ApiShieldPackApplicationBuilderExtensions.cs:L18-L43` | `UseCors()` runs before security headers middleware, so CORS preflight `OPTIONS` `204` responses receive **zero security headers**. |
| `ASP-M05` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs:L100-L128` | Only configures MVC `ApiBehaviorOptions`; zero Minimal API compatibility (`AddProblemDetails()` / `IProblemDetailsService` missing). |
| `ASP-M06` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs:L120` vs `README.md:L72` | Emits Kestrel `TraceIdentifier` instead of W3C `Activity.Current?.Id ?? context.HttpContext.TraceIdentifier` documented in `README.md`. |
| `ASP-M07` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs:L114-L115` | Hardcodes vendor brand URN `"urn:cemsamy:api-shield-pack:validation-error"` in public API HTTP 400 responses. |
| `ASP-M08` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs:L106-L110` | Exception-based `ModelError` entries (`ErrorMessage == ""`) project as `[""]` instead of safe fallback `"The input was not valid."`. |
| `ASP-M09` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs` / `ApplicationBuilderExtensions.cs` | Missing HSTS (`AddHsts`/`UseHsts`) and opt-in reverse-proxy `ForwardedHeaders` awareness. |
| `ASP-M10` | **MAJOR** | `ApiShieldPackServiceCollectionExtensions.cs:L35-L60` | Non-idempotent registration duplicates `BrotliCompressionProvider`/`GzipCompressionProvider` on repeated `AddApiShieldPack()` calls. |
| `ASP-m01` | **MINOR** | `ApiShieldPackServiceCollectionExtensions.cs:L40-L49` | Duplicates 5 MIME types already in `ResponseCompressionDefaults.MimeTypes` (`application/json`, `text/json`, `application/xml`, `text/xml`, `text/plain`). |
| `ASP-m02` | **MINOR** | `ApiShieldPackApplicationBuilderExtensions.cs:L21-L43` | Inline anonymous middleware lambda instead of dedicated `SecurityHeadersMiddleware`; raw header strings instead of `HeaderNames`; missing `X-Powered-By` stripping and `X-Permitted-Cross-Domain-Policies: none`. |
| `ASP-m03` | **MINOR** | `ApiShieldPackServiceCollectionExtensions.cs:L117`, `ApiShieldPackApplicationBuilderExtensions.cs:L12`, `README.md:L16-L85` | `ProblemDetails.Instance` omits `Request.PathBase`; missing guard when `UseApiShieldPack()` is called without `AddApiShieldPack()`; missing XML docs; README inaccuracies. |

### 2.2 Target v2.0.0 Contract

- **Public API:**
  - `ApiShieldPackDefaults` (`ConfigurationSectionName = "ApiShield"`, `CorsPolicyName = "Cemsamy.AspNetCore.ApiShieldPack.Cors"`).
  - `ApiShieldPackOptions` with nested options: `ApiShieldCompressionOptions`, `ApiShieldCorsOptions`, `ApiShieldSecurityHeadersOptions`, `ApiShieldHstsOptions`, `ApiShieldProblemDetailsOptions`, `ApiShieldForwardedHeadersOptions`.
  - `AddApiShieldPack(this IServiceCollection services, IConfiguration configuration, Action<ApiShieldPackOptions>? configure = null)` and `AddApiShieldPack(this IServiceCollection services, Action<ApiShieldPackOptions>? configure = null)` (resolves `IHostEnvironment` from DI; idempotent via `TryAddEnumerable`).
  - `UseApiShieldPack(this IApplicationBuilder app)` (verifies registration marker; executes `ForwardedHeaders` [if enabled] -> `ExceptionHandler`/`StatusCodePages` [if enabled] -> `Hsts` [non-Dev, if enabled] -> `UseMiddleware<SecurityHeadersMiddleware>()` -> `UseResponseCompression()` [if enabled] -> `UseCors(...)` [if enabled]).
  - Dedicated `SecurityHeadersMiddleware` applying all configured headers inside `context.Response.OnStarting(...)` (honoring `PreserveExistingHeaders = true` so endpoint `Cache-Control`/header overrides win) and using zero-allocation `PathString.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase)`.
- **Security Defaults & `ValidateOnStart()`:**
  - `Compression.EnableForHttps = false` (explicit opt-in only; deduplicated `AdditionalMimeTypes`: `"application/problem+json"`, `"image/svg+xml"`).
  - `SecurityHeaders.XXssProtection = "0"`; `CrossOriginResourcePolicy = "same-origin"` (configurable: `"same-origin"`, `"same-site"`, `"cross-origin"`, or `null`); `XPermittedCrossDomainPolicies = "none"`; `RemovePoweredByHeader = true`.
  - `Cors.AllowCredentials = false` (opt-in); consistent `ExposedHeaders` (`X-Correlation-Id`, `X-Request-Id`, `X-Pagination`) and `PreflightMaxAge = 10m` across Dev and Prod; explicit `AllowedOrigins` honored in Development too.
  - `ProblemDetails.ValidationProblemType = "https://tools.ietf.org/html/rfc9110#section-15.5.1"` (no `urn:cemsamy:` hardcode); registers `services.AddProblemDetails(...)` enriching both Minimal APIs and MVC validation errors with `Activity.Current?.Id ?? httpContext.TraceIdentifier` and full `PathBase.Add(Path)` instance; uses `new ValidationProblemDetails(context.ModelState)` so binding-exception errors never yield `[""]`.
  - `ApiShieldPackOptionsValidator : IValidateOptions<ApiShieldPackOptions>` with `.ValidateOnStart()` rejecting `"*"` + `AllowCredentials`, mixed `"*"` + explicit origins, malformed/trailing-slash/path origins, non-HTTPS origins with credentials outside Dev (unless opted in), CRLF header injection characters, `"1; mode=block"` in `XXssProtection`, invalid CORP/COOP/COEP values, tool paths without leading `'/'`, invalid HSTS preload config, and `ForwardedHeaders.Enabled` without trusted proxies/networks (unless `TrustAllProxies = true`).
- **Breaking Changes vs. v1.0.0:**
  - `AddApiShieldPack` drops mandatory `IHostEnvironment` parameter (resolved via DI).
  - `Compression.EnableForHttps` default flips `true` -> `false`.
  - `Cors.AllowCredentials` default flips forced `true` (non-Dev) -> `false`; configured `AllowedOrigins` are honored in Dev.
  - `X-XSS-Protection` changes `"1; mode=block"` -> `"0"`; `Cache-Control` runs in `OnStarting` and respects endpoint overrides.
  - Validation `ProblemDetails.Type` changes from `urn:cemsamy:...` to RFC 9110 URL; `traceId` emits W3C `Activity.Current?.Id ?? TraceIdentifier`.
  - `UseHsts()` enabled outside Dev by default; CSP tool-path matching uses strict segment boundaries.
- **Mandatory Tests (`tests/Cemsamy.AspNetCore.ApiShieldPack.Tests`):**
  - Validator startup tests (`ValidateOnStart()` failure matrix: `"*"`+credentials, trailing slash, CRLF headers, HSTS preload, open ForwardedHeaders, missing `AddApiShieldPack`).
  - Idempotency test (double `AddApiShieldPack` yields single Brotli + single Gzip provider, deduplicated MIME types).
  - `TestServer` tests: HTTPS uncompressed by default (BREACH), HTTP Brotli compressed, HTTPS compressed only when opted in; `Cache-Control` endpoint override preserved (`public, max-age=300` not overwritten); `X-XSS-Protection: 0`; CORP configurable/`null`; `/swagger` vs `/swagger-other` segment-matching security regression; CORS preflight `204` carries security headers + Dev/Prod parity; HSTS prod-HTTPS only; MVC + Minimal API `ProblemDetails` with W3C `Activity` `traceId`, `PathBase`, and safe fallback on exception `ModelError`.

---

## 3. Module 2 — `Cemsamy.AspNetCore.JwtSecurityCore` (Etappe 2)

### 3.1 Forensic Findings

| ID | Severity | Location | Finding |
| --- | --- | --- | --- |
| `JWT-C01` | **CRITICAL** | `JwtTokenService.cs:L57-L76,L93-L106,L140` | `ExtractUserIdFromRefreshToken` sets `ValidateLifetime = false` (accepts expired refresh tokens indefinitely) and never verifies the emitted `token_type = "refresh"` claim. |
| `JWT-C02` | **CRITICAL** | `JwtSecurityCoreServiceCollectionExtensions.cs:L29-L39`, `JwtTokenService.cs:L78-L106` | Missing `ValidAlgorithms`, `RequireSignedTokens = true`, `RequireExpirationTime = true`, and explicit `ValidTypes` (`at+jwt` vs `rt+jwt`), leaving algorithm-confusion/downgrade and cross-token-type gaps. |
| `JWT-C03` | **CRITICAL** | `JwtSecurityCoreServiceCollectionExtensions.cs:L49-L55`, `JwtSecurityOptions.cs:L10-L14`, `JwtTokenService.cs:L13-L15,L153` | Checks UTF-16 `SecretKey.Length < 32` instead of UTF-8 byte length `>= 32`, accepts whitespace/low-entropy/placeholder secrets and placeholder `Issuer`/`Audience` defaults (`"YourApplication"`), and `JwtTokenService` skips validation. |
| `JWT-C04` | **CRITICAL** | `JwtSecurityCoreServiceCollectionExtensions.cs:L20-L40,L49-L76` | Eager `section.Get<JwtSecurityOptions>()` snapshot captured in `AddJwtBearer` causes Bearer/Service drift when options are post-configured; missing `IValidateOptions<T>` + `ValidateOnStart()`; duplicated `TokenValidationParameters`. |
| `JWT-C05` | **CRITICAL** | `Argon2PasswordHasher.cs:L10-L21`, `JwtSecurityCoreServiceCollectionExtensions.cs:L43` | Unbounded concurrent Argon2 operations (64 MiB default per call, `Scoped` lifetime, no `SemaphoreSlim`) enable trivial CPU/OOM DoS on login endpoints. |
| `JWT-C06` | **CRITICAL** | `Argon2PasswordHasher.cs:L16-L21` | Unchecked `Argon2.Verify(hash, password)` blindly trusts PHC parameters (`m`, `t`, `p`, variant, version), enabling resource-amplification DoS via adversarial PHC strings and silent downgrade to `$argon2d$`/`$argon2i$`/`v=16`. |
| `JWT-C07` | **CRITICAL** | `Argon2PasswordHasher.cs:L12,L18-L20` | `VerifyPassword` throws on empty/whitespace/malformed hashes (HTTP 500 on malformed DB/login input); `HashPassword` uses `ThrowIfNullOrWhiteSpace` violating NIST SP 800-63B (must permit whitespace passwords while bounding max length). |
| `JWT-C08` | **CRITICAL** | `JwtTokenService.cs:L42-L45,L72-L75` | Bare `catch { return null; }` swallows misconfiguration and fatal exceptions with zero observability. |
| `JWT-M01` | **MAJOR** | `JwtTokenService.cs:L39,L69,L114-L117`, `JwtSecurityCoreServiceCollectionExtensions.cs:L27-L40` | Emits both `ClaimTypes.NameIdentifier` and `sub` while `MapInboundClaims` defaults `true`, producing duplicate `NameIdentifier` claims on `HttpContext.User`. |
| `JWT-M02` | **MAJOR** | `JwtTokenService.cs:L108-L151` | Omits `iat` and `nbf` claims; hardcodes `DateTime.UtcNow` instead of injectable `TimeProvider`. |
| `JWT-M03` | **MAJOR** | `JwtTokenService.cs:L1,L34,L64,L88,L103,L110,L133,L153` | Uses legacy `JwtSecurityTokenHandler` and allocates a new `SymmetricSecurityKey` per call, defeating `CryptoProviderCache`. |
| `JWT-M04` | **MAJOR** | `Argon2PasswordHasher.cs:L8-L22`, `IPasswordHasher.cs:L6-L11` | No `Argon2Options`, no `SuccessRehashNeeded` upgrade path, no explicit `CryptographicOperations.FixedTimeEquals` + `ZeroMemory`, and `mlock()` `LockFailException` risk in containers. |
| `JWT-M05` | **MAJOR** | `JwtSecurityCoreServiceCollectionExtensions.cs:L43-L44` | Registers `IPasswordHasher` and `IJwtTokenService` as `Scoped` instead of `Singleton`. |
| `JWT-M06` | **MAJOR** | `JwtSecurityOptions.cs:L10`, `JwtTokenService.cs:L88,L103,L153` | No signing key rotation (`SigningKeyId` / `PreviousSigningKeys`). |
| `JWT-M07` | **MAJOR** | `JwtSecurityCoreServiceCollectionExtensions.cs:L15,L26-L40` | `JwtBearerOptions.IncludeErrorDetails` defaults `true` (leaks failure reason in `WWW-Authenticate`); no `Action<JwtBearerOptions>` hook for `TokenRevocationKit` integration; duplicate call throws. |
| `JWT-M08` | **MAJOR** | `IJwtTokenService.cs:L8-L14`, `JwtTokenService.cs:L17-L55` | `GenerateTokens` lacks `Guid.Empty` guard, multi-role/custom claims, `jti`, and expiry metadata; `HashRefreshToken` lacks constant-time verification helper and uses allocating `SHA256.Create()`. |
| `JWT-M09` | **MAJOR** | `JwtSecurityOptions.cs:L16-L18` | No upper bounds on token lifetimes; `AccessTokenExpirationMinutes` defaults to `60` (recommend `15`); `ClockSkew` hardcoded to `TimeSpan.Zero`. |
| `JWT-m01` | **MINOR** | All `.cs` files, `README.md:L16-L94` | Missing XML docs; unsafe copy-paste secret placeholder and inaccurate `VerifyPassword`/refresh-expiry claims in `README.md`. |

### 3.2 Target v2.0.0 Contract

- **Public API:**
  - `JwtSecurityOptions` (`SecretKey = ""`, `SigningKeyId`, `PreviousSigningKeys`, `RefreshTokenSecretKey`, `Issuer = ""`, `Audience = ""`, `RefreshTokenAudience`, `SigningAlgorithm = HS256`, `AccessTokenExpirationMinutes = 15`, `RefreshTokenExpirationDays = 7`, `ClockSkew = 30s`, `AuthenticationScheme = "Bearer"`, `ConfigureDefaultAuthenticationScheme = true`, `MapInboundClaims = false`, `RequireHttpsMetadata = true`, `IncludeErrorDetails = false`, `SaveToken = false`, `EnforceExplicitTokenTypes = true`) + `JwtValidationKey`.
  - `Argon2Options` (OWASP-compliant defaults: `MemorySizeKiB = 19_456`, `Iterations = 2`, `DegreeOfParallelism = 1`, `SaltLengthBytes = 16`, `HashLengthBytes = 32`, `MaxPasswordLengthBytes = 1024`, `MaxConcurrentOperations = Math.Clamp(Environment.ProcessorCount, 1, 8)`, `ConcurrencyAcquireTimeout = 10s`, `MaxVerifyMemorySizeKiB = 131_072`, `MaxVerifyIterations = 10`, `MaxVerifyDegreeOfParallelism = 8`, `RequireLockedMemory = false`).
  - `PasswordVerificationResult` enum (`Failed`, `Success`, `SuccessRehashNeeded`).
  - `IPasswordHasher`: `string HashPassword(string password)`, `PasswordVerificationResult VerifyPassword(string password, string hash)`, `Task<string> HashPasswordAsync(string password, CancellationToken = default)`, `Task<PasswordVerificationResult> VerifyPasswordAsync(string password, string hash, CancellationToken = default)`.
  - `JwtTokenPair` record (`AccessToken`, `RefreshToken`, `AccessTokenId`, `RefreshTokenId`, `AccessTokenExpiresAtUtc`, `RefreshTokenExpiresAtUtc`) and `JwtTokenValidationResult` record (`IsValid`, `UserId`, `TokenId`, `ExpiresAtUtc`, `Principal`, `FailureReason`).
  - `IJwtTokenService`: `GenerateTokens(Guid userId, string email, string role, IEnumerable<Claim>? additionalClaims = null)`, `GenerateTokens(Guid userId, string email, IEnumerable<string> roles, IEnumerable<Claim>? additionalClaims = null)`, `ValidateAccessTokenAsync(string token, CancellationToken = default)`, `ValidateRefreshTokenAsync(string refreshToken, CancellationToken = default)`, `HashRefreshToken(string refreshToken)`, `VerifyRefreshTokenHash(string refreshToken, string expectedHash)`.
  - `AddJwtSecurityCore` overloads supporting `IConfiguration` and/or `Action<JwtSecurityOptions>`, optional `Action<Argon2Options>`, and optional `Action<JwtBearerOptions>`.
- **Security & Architecture Invariants:**
  - Single unified `TokenValidationParameters` factory backed by `IOptionsMonitor<JwtSecurityOptions>` + `TimeProvider`, wired into both `JsonWebTokenHandler` and `IConfigureNamedOptions<JwtBearerOptions>`.
  - Explicit `ValidAlgorithms = [opts.SigningAlgorithm]`, `RequireSignedTokens = true`, `RequireExpirationTime = true`, `ValidateIssuer = true`, `ValidateAudience = true`, `ValidateLifetime = true`, `ValidTypes = ["at+jwt"]` / `["rt+jwt"]`, HKDF-SHA256 derived refresh signing key when `RefreshTokenSecretKey` is null.
  - Emits single `sub` claim (no duplicate `ClaimTypes.NameIdentifier`), `jti` (UUIDv4), `iat`, `nbf`, `exp`, `email`, `role`.
  - `Argon2PasswordHasher` (`Singleton`, `IDisposable`): `SemaphoreSlim` concurrency ceiling, PHC pre-parse bounds + variant (`argon2id`) + version (`v=19`) enforcement, explicit `CryptographicOperations.FixedTimeEquals` and `CryptographicOperations.ZeroMemory`, NIST SP 800-63B password handling (allows spaces, caps length).
  - `JwtSecurityOptionsValidator` & `Argon2OptionsValidator` registered via `.ValidateOnStart()` enforcing UTF-8 byte length `>= 32/48/64`, placeholder/low-entropy rejection, OWASP Argon2 floor, and bounded expirations/clock skew.
- **Breaking Changes vs. v1.0.0:**
  - No default placeholder `SecretKey`/`Issuer`/`Audience`; startup fails fast if unconfigured.
  - `IJwtTokenService` replaces unsafe `ExtractUserIdFromRefreshToken` with lifetime-enforced `ValidateRefreshTokenAsync`, returns `JwtTokenPair` / `JwtTokenValidationResult`, and uses `at+jwt`/`rt+jwt` + HKDF refresh key separation.
  - `IPasswordHasher.VerifyPassword` returns `PasswordVerificationResult` and returns `Failed` (never throws) on invalid/malformed inputs.
  - `AccessTokenExpirationMinutes` defaults to `15`, `MapInboundClaims = false`, `IncludeErrorDetails = false`, DI lifetimes become `Singleton`.
- **Mandatory Tests (`tests/Cemsamy.AspNetCore.JwtSecurityCore.Tests`):**
  - Argon2 round-trip, unique 16-byte salts, whitespace/Unicode passwords, `SuccessRehashNeeded` on upgraded params, parallel concurrency cap, malformed/bcrypt/oversized-`m` adversarial PHC rejection without allocation, OWASP validator bounds.
  - JWT issuance (`jti`/`iat`/`nbf`/`exp`/`sub`/`typ`/`kid`), deterministic `FakeTimeProvider` expiry & `ClockSkew`, key rotation (`PreviousSigningKeys`), `alg:none` & `HS512` algorithm confusion rejection, refresh-token-as-access-token rejection, expired refresh token rejection (CRIT-01 regression), `HashRefreshToken`/`VerifyRefreshTokenHash`, `ValidateOnStart()` weak-key/placeholder matrix.
  - `TestServer` HTTP tests: `[Authorize]` + `[Authorize(Roles = "Admin")]` with single `sub` claim, `PostConfigure` sync between service & `JwtBearer`, custom `OnTokenValidated` hook, `401` without `error_description` leak (`IncludeErrorDetails = false`), expired/wrong-alg/refresh tokens return `401`.

---

## 4. Module 3 — `Cemsamy.AspNetCore.TokenRevocationKit` (Etappe 3)

### 4.1 Forensic Findings

| ID | Severity | Location | Finding |
| --- | --- | --- | --- |
| `TRK-C01` | **CRITICAL** | `RedisTokenBlacklistService.cs:L60-L64`, `HybridTokenBlacklistService.cs:L67-L71` | Hardcoded silent **fail-open** (`return false`) on any Redis failure — any transient Redis glitch allows revoked/stolen tokens through. |
| `TRK-C02` | **CRITICAL** | `HybridTokenBlacklistService.cs:L36-L47` | Silently swallows Redis write failures during `BlacklistTokenAsync`, causing permanent cross-node split-brain where other replicas keep accepting logged-out tokens. |
| `TRK-C03` | **CRITICAL** | `RedisTokenBlacklistService.cs:L44-L48,L60-L64`, `HybridTokenBlacklistService.cs:L44-L47,L67-L71` | Bare `catch (Exception)` swallows caller `OperationCanceledException`, logging false Redis errors and returning `false`. |
| `TRK-C04` | **CRITICAL** | `InMemoryTokenBlacklistService.cs:L10,L20-L22,L29,L35-L45`, `HybridTokenBlacklistService.cs:L12` | Unbounded `ConcurrentDictionary` (OOM DoS) + synchronous `O(N)` full-dictionary scan (`CleanupExpiredEntries()`) on **every** read and write. |
| `TRK-C05` | **CRITICAL** | `TokenRevocationKitServiceCollectionExtensions.cs:L53-L72` | Checks `services.Any(d => d.ServiceType == typeof(IDistributedCache))` -> silently hijacks host's `MemoryDistributedCache` in `Redis` mode, or pollutes global host `IDistributedCache` with `InstanceName = "token-revocation:"`. |
| `TRK-C06` | **CRITICAL** | `TokenRevocationKitServiceCollectionExtensions.cs:L20-L28,L32-L48`, `HybridTokenBlacklistService.cs:L20` | Registration-time `section.Get<TokenRevocationOptions>()` snapshot split-brain vs `IOptions<T>`; missing `ValidateOnStart()`; invalid enum values silently downgrade to `InMemory`. |
| `TRK-C07` | **CRITICAL** | `Cemsamy.AspNetCore.TokenRevocationKit.csproj:L14`, `README.md:L61-L89` | Zero ASP.NET Core integration shipped; README middleware snippet crashes with HTTP 500 on `Authorization: Bearer   `, runs pre-auth (Redis DoS amplification), omits `WWW-Authenticate`, and README logout crashes on expired tokens. |
| `TRK-M01` | **MAJOR** | `InMemoryTokenBlacklistService.cs:L38-L44` | TOCTOU race in `CleanupExpiredEntries`: key-only `_entries.TryRemove(entry.Key, out _)` can delete a freshly re-revoked entry. |
| `TRK-M02` | **MAJOR** | `InMemoryTokenBlacklistService.cs:L21`, `RedisTokenBlacklistService.cs:L41`, `HybridTokenBlacklistService.cs:L38` | Duplicate revocation overwrites unconditionally and can shorten an existing longer TTL. |
| `TRK-M03` | **MAJOR** | `TokenRevocationOptions.cs:L14,L16`, `TokenRevocationKitServiceCollectionExtensions.cs:L70`, `RedisTokenBlacklistService.cs:L67-L70` | Double key prefixing bug with defaults (`"token-revocation:token-revocation:blacklist:<hash>"`). |
| `TRK-M04` | **MAJOR** | `HybridTokenBlacklistService.cs:L50-L72` | Hybrid L1 never warms on cross-node Redis hits (keeps hitting Redis and loses revocation on subsequent Redis outage). |
| `TRK-M05` | **MAJOR** | `InMemoryTokenBlacklistService.cs:L12,L25` | Ignores `CancellationToken` completely. |
| `TRK-M06` | **MAJOR** | `InMemoryTokenBlacklistService.cs:L21,L32,L37`, `RedisTokenBlacklistService.cs:L29-L37` | Hardcodes `DateTimeOffset.UtcNow` instead of `TimeProvider`; lacks `DateTimeOffset expiresAt` overload, `ClockSkewBuffer`, and `MaxEntryTtl` overflow guard. |
| `TRK-M07` | **MAJOR** | `RedisTokenBlacklistService.cs:L16-L24`, `HybridTokenBlacklistService.cs:L17-L25` | Missing `ArgumentNullException.ThrowIfNull` on `cache` and `logger`. |
| `TRK-M08` | **MAJOR** | `TokenHashUtility.cs:L8-L13`, `HybridTokenBlacklistService.cs:L29,L39,L52,L64,L76` | Allocating `SHA256.Create()`, double-hashing every token in Hybrid mode, and no optional HMAC-SHA256 (`HashKey`) support. |
| `TRK-M09` | **MAJOR** | `TokenRevocationKitServiceCollectionExtensions.cs:L15,L30-L48` | No `Action<TokenRevocationOptions>` overload; registers unused standalone `InMemoryTokenBlacklistService` while Hybrid creates `new InMemoryTokenBlacklistService()`. |
| `TRK-m01` | **MINOR** | All `.cs` files, `README.md` | Missing XML docs, missing `.ConfigureAwait(false)`, non-source-generated logging, README drift. |

### 4.2 Target v2.0.0 Contract

- **Public API:**
  - `TokenRevocationProvider` (`InMemory`, `Redis`, `Hybrid`).
  - `TokenRevocationFailureMode` (`FailClosed` [default], `FailOpen`, `Throw`).
  - `TokenRevocationOptions` (`SectionName = "TokenRevocation"`, `Provider = InMemory`, `FailureMode = FailClosed`, `RedisConnectionString`, `UseExistingConnectionMultiplexer = false`, `KeyPrefix = "token-revocation:blacklist:"`, `HashKey`, `MaxInMemoryEntries = 100_000`, `InMemoryCleanupInterval = 1m`, `MaxEntryTtl = 30d`, `ClockSkewBuffer = 0`, `HybridL1MaxTtl = 15m`).
  - `TokenRevocationStoreException` & `TokenRevocationCapacityExceededException`.
  - `ITokenBlacklistService`: `BlacklistTokenAsync(string token, TimeSpan expiry, CancellationToken = default)`, `BlacklistTokenAsync(string token, DateTimeOffset expiresAt, CancellationToken = default)`, `IsBlacklistedAsync(string token, CancellationToken = default)`.
  - `AddTokenRevocationKit` overloads (`IConfiguration`, `Action<TokenRevocationOptions>`, and combined) + `UseTokenRevocation(this IApplicationBuilder app)` post-auth middleware (checks `context.User.Identity?.IsAuthenticated == true` first, extracts `jti` or validated bearer token, emits RFC 6750 `401` with `WWW-Authenticate: Bearer` or `503` on `TokenRevocationStoreException`).
- **Security & Architecture Invariants:**
  - Direct `StackExchange.Redis` (`IDatabase` behind testable store abstraction `ITokenRevocationRedisStore`) — never hijacks or pollutes global `IDistributedCache`; disposes kit-owned multiplexer cleanly while preserving host-provided `IConnectionMultiplexer`.
  - Single unified `KeyPrefix` + lowercase SHA-256 or HMAC-SHA256 hex digest computed **once** per call using `SHA256.HashData`/`HMACSHA256.HashData` (never stores or logs plaintext JWTs).
  - `TimeProvider` injected everywhere; `BlacklistTokenAsync(token, DateTimeOffset expiresAt)` skips already-expired tokens safely; monotonic TTL extension (`max(existing, new)`).
  - `InMemoryTokenBlacklistService`: `cancellationToken.ThrowIfCancellationRequested()`, atomic `TryRemove(KeyValuePair.Create(k, v))` (zero TOCTOU), throttled periodic sweep via `Interlocked` (zero O(N) per-request scan), bounded `MaxInMemoryEntries`.
  - `HybridTokenBlacklistService`: writes L1 + L2 (fails according to `FailureMode` on L2 write error), backfills L1 on L2 positive hit using stored 8-byte expiry timestamp capped at `HybridL1MaxTtl`, **never** negative-caches `false` in L1.
  - Explicit `catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }` before every store-failure `catch (Exception)`.
  - `TokenRevocationOptionsValidator : IValidateOptions<TokenRevocationOptions>` + `.ValidateOnStart()`.
- **Breaking Changes vs. v1.0.0:**
  - Default Redis failure mode changes from silent fail-open -> **`FailClosed`**.
  - `RedisInstanceName` + `CacheKeyPrefix` consolidated into single `KeyPrefix`; Redis key & payload format changes to single prefix + lowercase hex + 8-byte expiry timestamp.
  - `ITokenBlacklistService` adds `DateTimeOffset expiresAt` overload; service constructors inject `TimeProvider` and dedicated Redis store instead of unkeyed `IDistributedCache`.
  - `AddTokenRevocationKit` no longer reads or mutates host `IDistributedCache`.
- **Mandatory Tests (`tests/Cemsamy.AspNetCore.TokenRevocationKit.Tests`):**
  - Positive InMemory/Redis/Hybrid round-trip, `FakeTimeProvider` expiry, monotonic TTL extension, Hybrid L1 positive backfill & no negative caching, SHA-256 vs HMAC-SHA256 + large >4 KB token hashing, DI isolation from host `AddDistributedMemoryCache()`.
  - Concurrency/bounds: TOCTOU cleanup race test, `MaxInMemoryEntries` cap & sweep throttling, disposal ownership test.
  - Security/Fault-injection: `FailClosed` default vs `Throw` vs explicit `FailOpen`, Redis write failure propagation, cooperative `OperationCanceledException` across all 3 providers, zero plaintext token leakage in logs/exceptions, key-injection characters, `ValidateOnStart()` failure matrix.
  - `TestServer` HTTP integration: valid -> revoked -> `401` (`WWW-Authenticate: Bearer`), `Authorization: Bearer   ` & invalid JWT perform 0 blacklist calls and never return `500`, store outage returns `401`/`503` (never `200`).

---

## 5. Module 4 — `Cemsamy.AspNetCore.RateLimitingPolicyPack` (Etappe 4)

### 5.1 Forensic Findings

| ID | Severity | Location | Finding |
| --- | --- | --- | --- |
| `RLP-C01` | **CRITICAL** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L60-L76` (`L67`) | Uses full IPv6 `/128` (`RemoteIpAddress?.ToString()`) allowing trivial rate-limit bypass via IPv6 address rotation, and omits IPv4-mapped IPv6 (`::ffff:a.b.c.d`) unwrapping & `ScopeId` stripping. |
| `RLP-C02` | **CRITICAL** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L22-L35,L66-L75` | Unbounded partition cardinality in `DefaultPartitionedRateLimiter` (doubled by `GlobalLimiter` + named policy) enables memory-exhaustion OOM DoS (especially over 5-minute `PasswordReset` window). |
| `RLP-M01` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L22-L35`, `README.md:L48` | `GlobalLimiter` is documented as "global fallback" but actually chains ahead of every named policy (double-limiting `Api`, capping higher custom policies at 60/min, throttling `/health` and CORS `OPTIONS`). |
| `RLP-M02` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L37-L54` (`L40,L48-L53`) | Non-RFC 9457 `429` JSON response; `WriteAsJsonAsync` overwrites `ContentType` to `application/json`; lacks `type`, `title`, `status`, `detail`, `instance`, W3C `traceId`, and `IProblemDetailsService` support. |
| `RLP-M03` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L42-L53` | `Retry-After` header uses `"F0"` while body uses `Math.Ceiling`, causing ~50% header/body mismatch, invalid `Retry-After: 0` retry storms, `(int)` overflow risk, and fabricated `60s` fallback when metadata is absent. |
| `RLP-M04` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L37-L54` | `OnRejected` lacks `Response.HasStarted` guard, client-abort `OperationCanceledException` handling, and `HEAD` request body skip. |
| `RLP-M05` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L14-L76` | Zero configurability (`Options` / `IConfiguration` / `ValidateOnStart()` completely absent). |
| `RLP-M06` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L22-L35,L67` | No authenticated user partitioning (`ClaimTypes.NameIdentifier`/`sub`), causing noisy-neighbor DoS behind corporate/mobile NAT. |
| `RLP-M07` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L67` | Shared unnamespaced `"anonymous"` bucket when `RemoteIpAddress == null` causes cross-client lockout and key-space collisions. |
| `RLP-M08` | **MAJOR** | `README.md:L24-L40,L83-L86` | Reverse proxy trust boundary (`UseForwardedHeaders` with `KnownProxies`) and middleware ordering (`UseForwardedHeaders` -> `UseRouting` -> `UseCors` -> `UseAuthentication` -> `UseRateLimitingPolicyPack`) are undocumented; also lacks single-node in-memory disclaimer. |
| `RLP-M09` | **MAJOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L18-L33` | Non-idempotent registration throws `ArgumentException` on duplicate `AddRateLimitingPolicyPack()` call. |
| `RLP-m01` | **MINOR** | `RateLimitingPolicyPackServiceCollectionExtensions.cs:L37-L54`, all `.cs` files | Missing `Cache-Control: no-store` on `429`, zero structured logging, anonymous-type reflection serialization, redundant `StatusCode`/`ContentType` writes, missing XML docs. |

### 5.2 Target v2.0.0 Contract

- **Public API:**
  - `RateLimitingPolicyNames` (`Auth = "auth"`, `PasswordReset = "password-reset"`, `Api = "api"`).
  - `RateLimiterAlgorithm` (`SlidingWindow`, `FixedWindow`, `TokenBucket`), `PartitionKeyStrategy` (`ClientIp`, `AuthenticatedUserOrIp`), `MissingClientIpBehavior` (`UseSharedFallbackPartition`, `FailClosed`).
  - `RateLimitingPolicyPackOptions` (`SectionName = "RateLimitingPolicyPack"`) with `Auth`, `PasswordReset`, `Api`, `Global` (`GlobalRateLimitOptions` with `BypassWhenEndpointHasPolicy = true`, `BypassCorsPreflight = true`, `ExcludedPaths = ["/health", "/healthz", "/ready", "/live"]`), `AdditionalPolicies`, `Partitioning` (`Ipv4PrefixLength = 32`, `Ipv6PrefixLength = 64`, `NormalizeIpv4MappedIpv6 = true`, `MissingClientIpBehavior`, `UserIdClaimTypes = [ClaimTypes.NameIdentifier, "sub"]`, `MaxTrackedPartitionsPerPolicy = 10_000`, `MaxAllowedQueueLimit = 100`), `ProblemDetails` (`Type = "https://tools.ietf.org/html/rfc6585#section-4"` [RFC 6585 HTTP 429 standard — ZERO `urn:cemsamy:` hardcodes!], `Title = "Too Many Requests"`, `Detail`, `IncludeTraceId = true`, `IncludeInstance = true`, `IncludeRetryAfterInBody = true`, `DefaultRetryAfter = null`), and code hooks (`CustomPartitionKeyResolver`, `OnRejectedNotification`).
  - `AddRateLimitingPolicyPack` overloads: `()`, `(Action<RateLimitingPolicyPackOptions>)`, `(IConfiguration, string sectionName = ..., Action<RateLimitingPolicyPackOptions>? = null)` (idempotent via marker + `TryAddEnumerable`).
  - `UseRateLimitingPolicyPack(this IApplicationBuilder app)`.
- **Security & Architecture Invariants:**
  - **Never reads untrusted proxy/user headers** (`X-Forwarded-For`, `X-Real-IP`, `X-User-Id`). Uses only `Connection.RemoteIpAddress` (post-`UseForwardedHeaders`) and verified authenticated `HttpContext.User` claims (`IsAuthenticated == true`).
  - IPv4-mapped IPv6 MUST unwrap via `IsIPv4MappedToIPv6` + `MapToIPv4()` **before** IPv6 `/64` bitmasking; strips IPv6 `ScopeId`; strict key namespacing (`ip:v4:...`, `ip:v6:...`, `user:...`, `fallback:unknown`, `overflow:shared`).
  - Bounded active partition cardinality tracker (`MaxTrackedPartitionsPerPolicy`) routing excess unseen keys to `"overflow:shared"`; `QueueLimit = 0` default (Slowloris defense), capped by `MaxAllowedQueueLimit`.
  - RFC 9457 `429` `application/problem+json` response: checks `Response.HasStarted`, sets `Cache-Control: no-store`, computes single integer `Math.Max(1L, (long)Math.Ceiling(...))` for BOTH `Retry-After` header and `retryAfterSeconds` body (omitting when absent unless `DefaultRetryAfter` is set), emits W3C `Activity.Current?.Id ?? TraceIdentifier`, `Instance = Request.Path.Value` (never query string!), skips body on `HEAD`, catches client-abort `OperationCanceledException`, prefers `IProblemDetailsService` with fallback `WriteAsJsonAsync(..., contentType: "application/problem+json")`.
  - `RateLimitingPolicyPackOptionsValidator : IValidateOptions<RateLimitingPolicyPackOptions>` + `.ValidateOnStart()`.
- **Breaking Changes vs. v1.0.0:**
  - `429` wire payload changes from custom `application/json` to RFC 9457 `application/problem+json`.
  - `Retry-After` uses consistent ceiling `>= 1` across header and body and omits fabricated `60s` when metadata is missing.
  - IPv6 partitioned by `/64` subnet; IPv4-mapped IPv6 normalized to IPv4; `Api` partitions by authenticated user when authenticated; fallback key becomes `fallback:unknown`.
  - `GlobalLimiter` acts as true fallback (`BypassWhenEndpointHasPolicy = true`) and bypasses health/CORS preflights by default.
- **Mandatory Tests (`tests/Cemsamy.AspNetCore.RateLimitingPolicyPack.Tests`):**
  - Unit: IPv4/IPv6 CIDR masking (`/64`, `/56`, `/48`), IPv4-mapped IPv6 non-collapse regression, `ScopeId` stripping, namespace isolation (`user:` vs `ip:` vs `fallback:`), cardinality cap overflow, `Retry-After` rounding/overflow/clamp math (`0.001s -> 1`, `14.2s -> 15`, `MaxValue`), `ValidateOnStart()` matrix, idempotent double registration.
  - `TestServer` positive/edge: `Auth`/`PasswordReset`/`Api`/`Global` enforcement, RFC 9457 `application/problem+json` + `Cache-Control: no-store` + exact `Retry-After` header==body match + W3C `traceId` + query-string stripped from `instance`, `GlobalLimiter` true fallback + `/health` & `OPTIONS` bypass, `HEAD` 0-byte body, client abort resilience, `TokenBucket`/`FixedWindow`.
  - `TestServer` negative security: `X-Forwarded-For`/`X-Real-IP`/`X-User-Id` spoofing immunity, trusted `UseForwardedHeaders` integration, IPv6 `/64` rotation resistance, unauthenticated spoofed `Authorization` immunity, authenticated multi-user behind shared NAT isolation, `MissingClientIpBehavior.FailClosed`, `QueueLimit = 0` immediate rejection.

---

## 6. Module 5 — `Cemsamy.AspNetCore.ResilientHttpClientPack` (Etappe 5)

### 6.1 Forensic Findings

| ID | Severity | Location | Finding |
| --- | --- | --- | --- |
| `RHC-C01` | **CRITICAL** | `ResilientHttpClientBuilderExtensions.cs:L11-L17`, `ResilientHttpClientPackServiceCollectionExtensions.cs:L14-L24`, `README.md:L68-L73` | Bare `AddStandardResilienceHandler()` blindly retries **non-idempotent HTTP methods** (`POST`, `PATCH`, `PUT`, `DELETE`) — risking duplicate charges (`BillingApi` README example) and OAuth refresh-token family revocation (`ExternalAuth`). |
| `RHC-C02` | **CRITICAL** | `ResilientHttpClientPackServiceCollectionExtensions.cs:L14-L24`, `ResilientHttpClientBuilderExtensions.cs:L11-L17` | Pooled `SocketsHttpHandler` retains default `UseCookies = true` (shared `CookieContainer` across all callers), creating **cross-user/cross-tenant session cookie leakage**. |
| `RHC-C03` | **CRITICAL** | `ResilientHttpClientPackServiceCollectionExtensions.cs:L14-L24`, `ResilientHttpClientBuilderExtensions.cs:L11-L17` | Retains `AllowAutoRedirect = true` (`MaxAutomaticRedirections = 50`), leaking custom secret headers (`X-Api-Key`, `X-Auth-Token`) on `3xx` redirects and widening SSRF pivoting. |
| `RHC-M01` | **MAJOR** | `ResilientHttpClientBuilderExtensions.cs:L11-L17`, `ResilientHttpClientPackServiceCollectionExtensions.cs:L10-L27` | Zero configurability, no `Options`/`IConfiguration`/`IOptionsMonitor`/`ValidateOnStart()`, and no resilience profiles (`ExternalAuth` inherits 30s total timeout & `MinimumThroughput = 100`, so low-traffic IdP outages never open the circuit). |
| `RHC-M02` | **MAJOR** | `ResilientHttpClientBuilderExtensions.cs:L15`, `ResilientHttpClientPackServiceCollectionExtensions.cs:L14-L24` | Appends `ResilienceHandler` without clearing prior handlers, causing multiplicative retry stacking (`4 × 4 = 16`) with .NET Aspire `ConfigureHttpClientDefaults` or duplicate calls. |
| `RHC-M03` | **MAJOR** | `ResilientHttpClientPackServiceCollectionExtensions.cs:L14-L24`, `ResilientHttpClientBuilderExtensions.cs:L11-L17` | Unhardened `SocketsHttpHandler`: `ConnectTimeout = Infinite`, `AutomaticDecompression = None`, unconfigured `PooledConnectionLifetime`/`PooledConnectionIdleTimeout`. |
| `RHC-M04` | **MAJOR** | `README.md:L45-L60`, `ResilientHttpClientPackServiceCollectionExtensions.cs:L14-L24` | README `ExternalAuth` example calls `GetAsync("/oauth/token")` without `BaseAddress` (crashes at runtime and violates RFC 6749 `POST` for token endpoints). |
| `RHC-M05` | **MAJOR** | `ResilientHttpClientPackServiceCollectionExtensions.cs:L16,L22`, `ResilientHttpClientBuilderExtensions.cs:L11-L17` | `HttpClient.Timeout = Timeout.InfiniteTimeSpan` is not enforced inside the toolkit builder extension and README gives misleading advice. |
| `RHC-M06` | **MAJOR** | `ResilientHttpClientBuilderExtensions.cs:L11-L17` | Missing defense-in-depth sensitive header redaction (`Authorization`, `Cookie`, `X-Api-Key`, etc.) and unbounded server `Retry-After` delay capping (`MaxRetryAfterDelay`). |
| `RHC-m01` | **MINOR** | `Cemsamy.AspNetCore.ResilientHttpClientPack.csproj:L13-L15`, all `.cs` files, `README.md` | Unnecessary `<FrameworkReference Include="Microsoft.AspNetCore.App" />` prevents use in `Worker`/console hosts; missing XML docs; README inaccuracies. |

### 6.2 Target v2.0.0 Contract

- **Public API:**
  - `ResilientHttpClientNames` (`ExternalAuth = "ExternalAuth"`, `ExternalApi = "ExternalApi"`).
  - `ResilientHttpClientProfile` (`Standard`, `FastFail`, `BackgroundJob`), `RetrySafetyMode` (`SafeMethodsOnly`, `SafeMethodsOrIdempotencyKey`, `AllMethods`), `ResilientHttpRequestOptions` (`AllowRetryKey`, `DefaultIdempotencyKeyHeaderName = "Idempotency-Key"`).
  - `ResilientHttpClientPackOptions` (`DefaultSectionName = "ResilientHttpClientPack"`, `RegisterDefaultClients = true`, `ExternalAuth` [default `FastFail`], `ExternalApi` [default `Standard`], `Clients`).
  - `ResilientHttpClientOptions` (`BaseAddress`, `Profile`, `TotalRequestTimeout`, `AttemptTimeout`, `Retry`, `CircuitBreaker`, `RateLimiter`, `Transport`, `ReplaceExistingResilienceHandlers = true`, `AdditionalRedactedHeaders`, `CreatePreset(profile)`).
  - `AddResilientHttpClientPack` overloads (`Action<ResilientHttpClientPackOptions>? = null`, `IConfiguration`) and `AddToolkitResilience` / `AddToolkitStandardResilience` builder extensions.
- **Resilience Profiles & Mathematical Invariants (`ValidateOnStart()`):**
  - `Standard` (`ExternalApi`): Total `30s`, Attempt `10s`, Retries `3` (`1s` exp + jitter, `MaxDelay = 10s`, `MaxRetryAfterDelay = 10s`, `SafeMethodsOrIdempotencyKey`), CB (`FailureRatio = 0.10`, `MinThroughput = 30`, `Sampling = 30s`, `Break = 15s`), Transport (`Connect = 5s`, `PooledLifetime = 5m`, `Idle = 1m`, `UseCookies = false`, `AllowAutoRedirect = false`, `Decompression = GZip | Deflate | Brotli`).
  - `FastFail` (`ExternalAuth`): Total `10s`, Attempt `3s`, Retries `2` (`300ms` exp + jitter, `MaxDelay = 2s`, `MaxRetryAfterDelay = 3s`, `SafeMethodsOnly`), CB (`FailureRatio = 0.20`, `MinThroughput = 20`, `Sampling = 15s`, `Break = 15s`), Transport (`Connect = 2s`, `UseCookies = false`, `AllowAutoRedirect = false`).
  - `BackgroundJob`: Total `120s`, Attempt `30s`, Retries `4` (`2s` exp + jitter, `MaxDelay = 30s`, `MaxRetryAfterDelay = 30s`, `SafeMethodsOrIdempotencyKey`), CB (`FailureRatio = 0.25`, `MinThroughput = 20`, `Sampling = 60s`, `Break = 30s`), Transport (`Connect = 10s`, `UseCookies = false`, `AllowAutoRedirect = false`).
  - **Enforced Validator Rules:** `0 < ConnectTimeout <= AttemptTimeout < TotalRequestTimeout`, `CircuitBreaker.SamplingDuration >= 2 * AttemptTimeout`, `FailureRatio in (0, 1]`, `MinimumThroughput >= 2`, `BreakDuration >= 500ms`, `MaxRetryAttempts in [0, 10]`, `PooledConnectionIdleTimeout <= PooledConnectionLifetime`, `MaxAutomaticRedirections in [1, 10]`, absolute `http`/`https` `BaseAddress`.
- **Security & Implementation Invariants:**
  - Idempotent retry predicate MUST read `args.Context.GetRequestMessage()` (handles exception outcomes where `Outcome.Result == null`!) and fail closed (`false`) if missing.
  - Non-destructive `ConfigurePrimaryHttpMessageHandler((handler, _) => { if (handler is SocketsHttpHandler s) { ... } })` + `SetHandlerLifetime(Timeout.InfiniteTimeSpan)` + `ConfigureHttpClient(static c => c.Timeout = Timeout.InfiniteTimeSpan)`.
  - Dynamic reload support via `IOptionsMonitor<ResilientHttpClientOptions>`.
  - Clears existing resilience handlers when `ReplaceExistingResilienceHandlers == true` (prevents multiplicative retry stacking).
  - Defense-in-depth sensitive header redaction; zero `DangerousAcceptAnyServerCertificateValidator`.
- **Breaking Changes vs. v1.0.0:**
  - Non-idempotent methods (`POST`, `PUT`, `PATCH`, `DELETE`) no longer retried by default unless `Idempotency-Key` header, `AllowRetryKey`, or `RetrySafetyMode.AllMethods` is explicitly used.
  - `UseCookies` defaults to `false`; `AllowAutoRedirect` defaults to `false`; `AutomaticDecompression` defaults to `GZip | Deflate | Brotli`.
  - `ExternalAuth` switches to `FastFail` profile; duplicate resilience handlers are replaced by default.
  - Adding optional `Action<...>? configure = null` parameters is binary-breaking (source-compatible for 0-arg callers).
- **Mandatory Tests (`tests/Cemsamy.AspNetCore.ResilientHttpClientPack.Tests`):**
  - Positive: default registration + `Timeout.InfiniteTimeSpan`, transient retry on `GET`/`HEAD`/`OPTIONS`, exponential+jitter backoff, `Retry-After` honoring + `MaxRetryAfterDelay` clamping, circuit breaker `Closed -> Open -> HalfOpen -> Closed` (`FakeTimeProvider`), all 3 presets (including `BackgroundJob > 100s`), `IConfiguration` + `IOptionsMonitor` reload, `TestServer` non-destructive handler preservation.
  - Edge/Idempotency: Aspire/duplicate handler anti-stacking (exact `1 + N` calls, not `(1 + N)²`), non-retryable `4xx`, caller `CancellationToken`, `Idempotency-Key` opt-in vs blank header, per-request `AllowRetryKey`, exception-path `POST` non-retry (`Outcome.Result == null`).
  - Negative Security & Validation: `POST`/`PATCH`/`PUT`/`DELETE` execute strictly 1 time by default; loopback Kestrel `SocketsHttpHandler` cookie isolation (`UseCookies == false`); loopback redirect blocking (`302` never leaks `X-Api-Key` / `Authorization`); `AttemptTimeout` vs `TotalRequestTimeout` enforcement; full `ValidateOnStart()` rejection matrix; sensitive header log redaction verification.

---

## 7. Open Design Decisions for User Confirmation (Pre-Phase B)

All defaults in this specification are production-hardened and ready for autonomous execution. Before starting Phase B, the user may optionally override any of these 5 balanced design choices:

1. **`JwtSecurityCore` — Argon2 Default Memory Cost:**
   - *Spec Default (Option A):* `19 MiB` (`19456 KiB`), `t=2`, `p=1` (OWASP 2024–2026 baseline; container-safe under concurrent logins).
   - *Alternative (Option B):* `64 MiB`, `t=3`, `p=1` (Isopoh default; stronger GPU resistance, requires tighter `MaxConcurrentOperations = 2–4`).
2. **`JwtSecurityCore` — Refresh Token Format:**
   - *Spec Default (Option A):* Signed JWT (`typ: "rt+jwt"`, HKDF-derived refresh signing key, strict lifetime & `token_type` verification).
   - *Alternative (Option B):* Opaque 256-bit CSPRNG Base64Url token (requires DB lookup for `userId`, larger break from v1).
3. **`TokenRevocationKit` — Redis Backing Layer:**
   - *Spec Default (Option A):* Direct `StackExchange.Redis` (`IDatabase` via testable abstraction) — eliminates `MemoryDistributedCache` hijack and enables atomic monotonic TTL & L1 backfill.
   - *Alternative (Option B):* Keyed `IDistributedCache` (`AddKeyedSingleton<IDistributedCache>("TokenRevocationKit")`) — keeps arbitrary `IDistributedCache` provider portability at the cost of Redis Hash/Lua overhead.
4. **`ApiShieldPack` — Default `Cross-Origin-Resource-Policy` & `X-XSS-Protection`:**
   - *Spec Default (Option A):* `CORP = "same-origin"` (configurable to `"same-site"` / `"cross-origin"` / `null`) and `X-XSS-Protection = "0"` (OWASP explicit auditor disable).
   - *Alternative (Option B):* `CORP = "cross-origin"` or `null` (easier for cross-origin media APIs) and `X-XSS-Protection = null` (omit header completely).
5. **`RateLimitingPolicyPack` — `GlobalLimiter` Mode:**
   - *Spec Default (Option A):* True fallback (`BypassWhenEndpointHasPolicy = true`, excludes `/health*` and CORS `OPTIONS`).
   - *Alternative (Option B):* Always-on aggregate ceiling (`BypassWhenEndpointHasPolicy = false`) capping total per-IP volume across all endpoints combined.
