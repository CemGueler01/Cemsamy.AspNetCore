# .NET 10 Global Invariants (`IGlobalInvariants`) — `Cemsamy.AspNetCore`

Every commit on `feat/v2-production-hardening` (from Etappe 0 onward in Phase B) and the final `v2.0.0` release MUST uphold all invariants below without exception.

## 1. Target Framework & Compiler Strictness

- **Target Framework:** `net10.0` across all 5 library projects under `src/` and all test projects under `tests/`.
- **Nullable Reference Types:** `<Nullable>enable</Nullable>` globally enabled in `Directory.Build.props`; zero nullable warnings (`CS8600`–`CS8669`).
- **Warnings as Errors:** `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` globally enabled for `src/` (and enforced on `Release` builds across the entire solution).
- **Roslyn / .NET Analyzers:**
  - `<EnableNETAnalyzers>true</EnableNETAnalyzers>`
  - `<AnalysisLevel>latest-recommended</AnalysisLevel>`
  - `<EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>`
  - Zero analyzer warnings across all `src/` projects.
- **Public API XML Documentation:**
  - `<GenerateDocumentationFile>true</GenerateDocumentationFile>` in `Directory.Build.props`.
  - `CS1591` MUST NOT be suppressed in `Directory.Build.props` or any `src/**/*.csproj` (test projects under `tests/` may suppress `CS1591` via `tests/Directory.Build.props`).
  - Every `public` and `protected` type, method, property, constant, enum, and enum member in `src/` MUST carry accurate XML documentation comments (`<summary>`, `<param>`, `<returns>`, `<exception>` where applicable).

## 2. Reproducible Builds, SourceLink & NuGet Packaging

- **Deterministic Builds:** `<Deterministic>true</Deterministic>` and `<ContinuousIntegrationBuild Condition="'$(CI)' == 'true'">true</ContinuousIntegrationBuild>`.
- **SourceLink:** `Microsoft.SourceLink.GitHub` referenced centrally via `Directory.Packages.props` and enabled for all `src/` packages (`<EmbedUntrackedSources>true</EmbedUntrackedSources>`, `<PublishRepositoryUrl>true</PublishRepositoryUrl>`).
- **Central Package Management:** All NuGet package versions MUST be declared in `Directory.Packages.props` (`<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>`). Zero inline `Version="..."` attributes in `.csproj` files.
- **Unified Suite Version:** All 5 NuGet packages MUST resolve to version `2.0.0` (single source of truth in `Directory.Build.props` `<Version>2.0.0</Version>` or explicit synchronized `<Version>2.0.0</Version>` with no conflicting overrides).
- **Packaging Verification (`dotnet pack -c Release`):**
  - Must succeed with `exit 0` and produce exactly all 5 `.nupkg` and all 5 `.snupkg` artifacts at version `2.0.0`:
    1. `Cemsamy.AspNetCore.ApiShieldPack.2.0.0.nupkg` (+ `.snupkg`)
    2. `Cemsamy.AspNetCore.JwtSecurityCore.2.0.0.nupkg` (+ `.snupkg`)
    3. `Cemsamy.AspNetCore.RateLimitingPolicyPack.2.0.0.nupkg` (+ `.snupkg`)
    4. `Cemsamy.AspNetCore.ResilientHttpClientPack.2.0.0.nupkg` (+ `.snupkg`)
    5. `Cemsamy.AspNetCore.TokenRevocationKit.2.0.0.nupkg` (+ `.snupkg`)
  - Every `.nupkg` MUST contain:
    - `README.md` (`PackageReadmeFile`)
    - `lib/net10.0/<PackageId>.dll`
    - `lib/net10.0/<PackageId>.xml` (non-empty generated XML docs)

## 3. ASP.NET Core & Security Architecture Standards

- **Options & Startup Validation:** Every configurable module MUST expose a strongly-typed `<Module>Options` class supporting `Action<TOptions>` and/or `IConfiguration` binding, validated eagerly via `ValidateOnStart()` (using `IValidateOptions<TOptions>` and/or DataAnnotations).
- **Deterministic Time:** Time-dependent logic (JWT issuance/expiry, token revocation TTLs, rate-limit calculations where custom) MUST inject `TimeProvider` (defaulting to `TimeProvider.System` via DI `TryAddSingleton(TimeProvider.System)`).
- **No Plaintext Secrets / Tokens:**
  - Zero hardcoded secrets, signing keys, connection strings, API keys, or real JWTs anywhere in the repository (tests may use clearly synthetic test fixtures like `"test-signing-key-minimum-32-bytes-long!"`).
  - Tokens MUST never be stored or logged in plaintext (always hashed before cache/Redis key construction).
- **Safe Defaults (Secure-by-Default):**
  - No HTTPS response compression enabled by default (BREACH protection).
  - No deprecated `X-XSS-Protection: 1; mode=block`.
  - No blind retries on non-idempotent HTTP methods (`POST`, `PATCH`).
  - No trust of spoofable `X-Forwarded-For` headers without ASP.NET Core `ForwardedHeadersMiddleware`.
  - Constant-time cryptographic comparisons (`CryptographicOperations.FixedTimeEquals`) where secret digests are compared.
  - Explicit JWT algorithm allow-list (`ValidAlgorithms`) and minimum 256-bit HMAC key enforcement.

## 4. Testing & CI Gate Invariants

- **Test Coverage:** Each of the 5 modules MUST have a dedicated xUnit test project under `tests/Cemsamy.AspNetCore.<Module>.Tests/` included in `Cemsamy.AspNetCore.sln`.
- **Test Types Required per Module:**
  - Positive functional tests
  - Edge-case & options validation (`ValidateOnStart()`) tests
  - Security negative tests (attack/misconfiguration regression tests)
  - In-memory ASP.NET Core `TestServer` HTTP pipeline integration tests where middleware/DI/endpoints are involved
- **100% Green Execution:** `dotnet test Cemsamy.AspNetCore.sln -c Release --no-build` MUST pass with 0 failed tests and 0 skipped tests.
- **CI Enforcement:**
  - `.github/workflows/ci.yml` MUST run on `push` and `pull_request` executing `dotnet restore`, `dotnet build -c Release`, `dotnet test -c Release`, `dotnet pack -c Release`, and the verification oracle.
  - `.github/workflows/publish.yml` MUST run `dotnet test -c Release` as a mandatory gate BEFORE `dotnet pack` and `dotnet nuget push`.

## 5. Repository Hygiene

- No unwanted deletions of existing public modules, `LICENSE`, or documentation files.
- `CHANGELOG.md` MUST exist at repository root following Keep a Changelog format, documenting `v1.0.0` and `v2.0.0` (including Breaking Changes and Migration Guide).
- `git status` after verification runs MUST remain clean of untracked temporary files (`bin/`, `obj/`, `artifacts/`, `TestResults/`).
