# Cemsamy.AspNetCore

`Cemsamy.AspNetCore` is a production-hardened, modular infrastructure suite for `.NET 10 LTS` (`net10.0`) APIs and backend services. It packages the cross-cutting building blocks that teams typically rebuild on every project: JWT authentication and Argon2id password hashing, fail-closed token revocation, API hardening middleware, subnet-aware rate limiting, and idempotency-safe resilient outbound HTTP.

The toolkit is designed for production safety, fail-fast startup validation (`ValidateOnStart`), clean DI composition, and selective adoption. Each package is independent and installable on its own.

## Philosophy

- `Modular`: install only the infrastructure modules you actually need.
- `Hardened by default`: BREACH-safe compression, fail-closed revocation, pinned JWT algorithms, subnet-aware rate limiting, and idempotency-safe HTTP retries.
- `Fail-fast validation`: every module validates configuration invariants at startup via `IValidateOptions<T>` and `ValidateOnStart()`.
- `Performance-first`: built on native `.NET 10` primitives (`JsonWebTokenHandler`, `TimeProvider`, `SHA256.HashData`, `IProblemDetailsService`, `Microsoft.Extensions.Http.Resilience`).

## Installation

Choose one or more packages and add them directly to your project:

```bash
dotnet add package Cemsamy.AspNetCore.JwtSecurityCore --version 2.0.0
```

All packages in this suite target `.NET 10 LTS` (`net10.0`).

## Modules

| Package | Summary | Install | Docs |
| --- | --- | --- | --- |
| `Cemsamy.AspNetCore.JwtSecurityCore` | Hardened `JsonWebTokenHandler` (`at+jwt` / `rt+jwt`, HKDF refresh key separation, key rotation) and bounded-concurrency OWASP Argon2id password hashing. | `dotnet add package Cemsamy.AspNetCore.JwtSecurityCore` | [README](src/Cemsamy.AspNetCore.JwtSecurityCore/README.md) |
| `Cemsamy.AspNetCore.TokenRevocationKit` | Fail-closed by default `InMemory`, direct `StackExchange.Redis`, and L1/L2 `Hybrid` token revocation with `UseTokenRevocation()` post-auth middleware. | `dotnet add package Cemsamy.AspNetCore.TokenRevocationKit` | [README](src/Cemsamy.AspNetCore.TokenRevocationKit/README.md) |
| `Cemsamy.AspNetCore.ApiShieldPack` | BREACH-safe response compression, validated CORS, HSTS, opt-in `ForwardedHeaders`, `OnStarting` security headers, and RFC 9110 `ProblemDetails` for Minimal APIs & MVC. | `dotnet add package Cemsamy.AspNetCore.ApiShieldPack` | [README](src/Cemsamy.AspNetCore.ApiShieldPack/README.md) |
| `Cemsamy.AspNetCore.RateLimitingPolicyPack` | Subnet-aware IP/user rate-limiting policies (`auth`, `password-reset`, `api`, fallback `Global`) with bounded partition cardinality and RFC 9457 `429` responses. | `dotnet add package Cemsamy.AspNetCore.RateLimitingPolicyPack` | [README](src/Cemsamy.AspNetCore.RateLimitingPolicyPack/README.md) |
| `Cemsamy.AspNetCore.ResilientHttpClientPack` | Idempotency-safe named `HttpClient` presets (`Standard`, `FastFail`, `BackgroundJob`) and `SocketsHttpHandler` cookie/redirect/log-redaction hardening. | `dotnet add package Cemsamy.AspNetCore.ResilientHttpClientPack` | [README](src/Cemsamy.AspNetCore.ResilientHttpClientPack/README.md) |

## Release Packages

The toolkit ships as a single suite. Every release publishes all 5 packages at the same unified semantic version (`2.0.0`).

- current release version: `2.0.0` (see [CHANGELOG.md](CHANGELOG.md) for breaking changes and the `1.0.0 -> 2.0.0` migration guide)
- package license: `MIT`
- source repository: [github.com/CemGueler01/Cemsamy.AspNetCore](https://github.com/CemGueler01/Cemsamy.AspNetCore)

## Development & Testing

Restore, build, test, and pack the full solution from the repository root:

```bash
dotnet restore Cemsamy.AspNetCore.sln
dotnet build Cemsamy.AspNetCore.sln -c Release
dotnet test Cemsamy.AspNetCore.sln -c Release --no-build
dotnet pack Cemsamy.AspNetCore.sln -c Release --no-build
```

Run the full v2.0.0 production-hardening verification oracle (static contract gates `0..6`, full solution build/tests, and `.nupkg`/`.snupkg` artifact inspection):

```bash
python3 scripts/verify_v2_hardening.py --all --with-tests
```

## CI/CD Gates

Automated quality and security gates run via GitHub Actions:

- **Continuous Integration ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))**: Triggers on `push` (`main`, `feat/**`) and `pull_request` with `contents: read` permissions. Executes `dotnet restore`, `dotnet build -c Release --no-restore -p:ContinuousIntegrationBuild=true`, `dotnet test -c Release --no-build`, `dotnet pack -c Release --no-build`, and `python3 scripts/verify_v2_hardening.py --all`.
- **NuGet Release Publishing ([`.github/workflows/publish.yml`](.github/workflows/publish.yml))**: Triggers on `release.published` with `contents: read` permissions. Validates the `vX.Y.Z` tag (for example, `v2.0.0`), passes `-p:Version="$PACKAGE_VERSION"` to `dotnet build`, enforces `dotnet test` and `python3 scripts/verify_v2_hardening.py --all` **before** `dotnet pack`, and pushes `.nupkg` and `.snupkg` packages to NuGet.org using the `NUGET_API_KEY` repository secret.
