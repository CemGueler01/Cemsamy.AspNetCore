# Cemsamy.AspNetCore

`Cemsamy.AspNetCore` is a modular infrastructure suite for `.NET 10` APIs and backend services. It packages the cross-cutting building blocks that teams typically rebuild on every project: authentication primitives, token revocation, API hardening, rate limiting, and resilient outbound HTTP.

The toolkit is designed for production use, clean composition, and selective adoption. Each package is independent and installable on its own.

## Philosophy

- `Modular`: install only the infrastructure modules you actually need.
- `Lean`: small public surfaces, clear entrypoints, and minimal framework friction.
- `Performance-first`: favor native ASP.NET Core primitives and current .NET platform features over unnecessary abstraction.

## Installation

Choose one or more packages and add them directly to your API:

```bash
dotnet add package Cemsamy.AspNetCore.JwtSecurityCore
```

All packages in this suite target `.NET 10 LTS`.

## Modules

| Package | Summary | Install | Docs |
| --- | --- | --- | --- |
| `Cemsamy.AspNetCore.JwtSecurityCore` | JWT token issuance and Argon2 password hashing for ASP.NET Core authentication flows. | `dotnet add package Cemsamy.AspNetCore.JwtSecurityCore` | [README](src/Cemsamy.AspNetCore.JwtSecurityCore/README.md) |
| `Cemsamy.AspNetCore.TokenRevocationKit` | In-memory, Redis, and hybrid token revocation services for JWT logout and blacklist flows. | `dotnet add package Cemsamy.AspNetCore.TokenRevocationKit` | [README](src/Cemsamy.AspNetCore.TokenRevocationKit/README.md) |
| `Cemsamy.AspNetCore.ApiShieldPack` | API hardening primitives for compression, CORS, security headers, and validation problem responses. | `dotnet add package Cemsamy.AspNetCore.ApiShieldPack` | [README](src/Cemsamy.AspNetCore.ApiShieldPack/README.md) |
| `Cemsamy.AspNetCore.RateLimitingPolicyPack` | Predefined ASP.NET Core rate-limiting policies with standardized `429` responses. | `dotnet add package Cemsamy.AspNetCore.RateLimitingPolicyPack` | [README](src/Cemsamy.AspNetCore.RateLimitingPolicyPack/README.md) |
| `Cemsamy.AspNetCore.ResilientHttpClientPack` | Named resilient HTTP clients and reusable client-builder extensions built on the modern .NET resilience stack. | `dotnet add package Cemsamy.AspNetCore.ResilientHttpClientPack` | [README](src/Cemsamy.AspNetCore.ResilientHttpClientPack/README.md) |

## Release Packages

The toolkit ships as a single suite. Every release publishes all 5 packages at the same semantic version.

- current launch version: `1.0.0`
- package license: `MIT`
- source repository: [github.com/CemGueler01/Cemsamy.AspNetCore](https://github.com/CemGueler01/Cemsamy.AspNetCore)

## Development

Build the full toolkit from the repo root:

```bash
dotnet build Cemsamy.AspNetCore.sln -c Release
```

Pack every module for local validation:

```bash
dotnet pack Cemsamy.AspNetCore.sln -c Release --no-build
```

## Publishing

Publishing is automated through GitHub Actions on `release.published`.

- create a GitHub Release using a tag in the form `v1.0.0`
- the workflow validates the semver tag
- all 5 packages are built, packed, and pushed to NuGet.org
- NuGet authentication is provided through the `NUGET_API_KEY` repository secret
