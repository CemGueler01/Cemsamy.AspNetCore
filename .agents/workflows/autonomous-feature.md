# Autonomous Feature & Production-Hardening Workflow (Phase A -> Phase B)

This workflow governs two-stage autonomous execution for `Cemsamy.AspNetCore` upgrades using the Inversion-of-Control (IoC) Kernel (`autonomous-ioc-kernel.md`) and `.NET 10` Global Invariants (`dotnet-global-invariants.md`).

---

## Stage 1 — Phase A: Forensic Audit, Contract & Oracle Injection (0 Bytes Prod Diff)

**Goal:** Establish an uncorruptible, machine-verified specification and oracle before touching a single line of production code.

1. **Step A0 — Forensic Audit:**
   - Spawn isolated read-only `research` subagents (1 per module under `src/`) + coordinator packaging/CI audit.
   - Catalog every `CRITICAL`, `MAJOR`, and `MINOR` defect with exact `file:line` references.
2. **Step A1 — Branch & IoC Setup:**
   - Create local feature branch `feat/v2-production-hardening` from `main`.
   - Author `.agents/rules/autonomous-ioc-kernel.md`, `.agents/rules/dotnet-global-invariants.md`, and `.agents/workflows/autonomous-feature.md`.
   - Classify the Phase B `IWorkGraph`.
3. **Step A2 — Deterministic Contract (`ISpecContract`):**
   - Author `docs/specs/v2_hardening-design.md` (human-readable engineering specification, API signatures, breaking changes, migration rules, test matrix).
   - Author `docs/specs/v2_hardening_contracts.json` (machine-readable invariants, forbidden patterns, required symbols, package/CI requirements).
4. **Step A3 — Verification Oracle (`IOracle`) & `--self-test`:**
   - Implement `scripts/verify_v2_hardening.py` supporting `--gate <0..6>`, `--all`, `--with-tests`, `--baseline`, and `--self-test`.
   - Execute `python3 scripts/verify_v2_hardening.py --self-test` and verify `100% PASS` on synthetic positive and negative fixtures.
5. **Step A4 & A5 — Baseline Audit, Independent Verifier & Read-Only Lock:**
   - Execute `python3 scripts/verify_v2_hardening.py --baseline` against unmodified `v1.0.0` to prove real defect detection.
   - Invoke an independent `verifier` subagent to confirm:
     - `git diff -- src/ .github/` is strictly `0` bytes.
     - `--self-test` passes `100%`.
     - Contract and `IWorkGraph` are internally consistent across all 5 modules.
   - Commit Phase A artifacts atomically to `feat/v2-production-hardening` and freeze contract + oracle as **READ-ONLY**.

---

## Stage 2 — Phase B: Autonomous Execution (`/goal` Handoff)

**Start Condition:** Fresh session on `feat/v2-production-hardening` using `/goal`, reading:
- `.agents/rules/autonomous-ioc-kernel.md`
- `.agents/rules/dotnet-global-invariants.md`
- `docs/specs/v2_hardening-design.md`
- `docs/specs/v2_hardening_contracts.json`

**Prerequisites Check:** Confirm `.NET 10 SDK` (`dotnet --list-sdks` includes `10.0.x`) is installed locally before running `--with-tests` gates.

### `IWorkGraph` — Hybrid (Type A Sequential + Type B Isolated Module Nodes)

| Etappe | Type | Node / Scope | Deliverables | Verification Gate |
| --- | --- | --- | --- | --- |
| **Etappe 0** | Type A (Foundation) | Build, Packaging & Test Scaffolding | Hardened `Directory.Build.props` (`Version=2.0.0`, `TreatWarningsAsErrors=true`, `EnableNETAnalyzers=true`, `AnalysisLevel=latest-recommended`, remove `CS1591` suppression, SourceLink), `Directory.Packages.props` (SourceLink + xUnit + TestHost + coverlet), `tests/Directory.Build.props`, solution folders & 5 test project stubs registered in `Cemsamy.AspNetCore.sln` | `python3 scripts/verify_v2_hardening.py --gate 0 --with-tests` |
| **Etappe 1** | Type B (Module 1) | `Cemsamy.AspNetCore.ApiShieldPack` | `ApiShieldPackOptions` + validator (`ValidateOnStart()`), opt-in HTTPS compression (`false` default), `OnStarting` security/cache middleware class, OWASP headers (`X-XSS-Protection: 0`, configurable CORP), `StartsWithSegments`, CORS guard, `AddProblemDetails()` + W3C `traceId`, deduplicated MIME types, XML docs, xUnit + `TestServer` tests, updated module `README.md` | `python3 scripts/verify_v2_hardening.py --gate 1 --with-tests` |
| **Etappe 2** | Type B (Module 2) | `Cemsamy.AspNetCore.JwtSecurityCore` | Hardened `Argon2PasswordHasher` (OWASP params, 16-byte salt, `CryptographicOperations.FixedTimeEquals`, concurrency semaphore DoS protection, rehash check), hardened `JwtTokenService` (256-bit UTF-8 key guard, `ValidAlgorithms`, `jti`, `TimeProvider`, `ValidateOnStart()`, `JsonWebTokenHandler`), XML docs, xUnit + `TestServer` tests, updated module `README.md` | `python3 scripts/verify_v2_hardening.py --gate 2 --with-tests` |
| **Etappe 3** | Type B (Module 3) | `Cemsamy.AspNetCore.TokenRevocationKit` | `TokenRevocationOptions` + `ValidateOnStart()`, explicit `TokenRevocationFailureMode` (`FailClosed` [default] / `FailOpen` / `Throw`), direct `StackExchange.Redis` store (no `IDistributedCache` hijack), `TimeProvider`, skip expired tokens, bounded `InMemoryTokenBlacklistService` with throttled sweep & atomic `TryRemove`, `TokenHashUtility` SHA-256/HMAC-SHA256 + single `KeyPrefix` (no plaintext JWTs), full `CancellationToken` & `OperationCanceledException` propagation, `UseTokenRevocation(this IApplicationBuilder app)` post-auth middleware, XML docs, xUnit + `TestServer` tests, updated module `README.md` | `python3 scripts/verify_v2_hardening.py --gate 3 --with-tests` |
| **Etappe 4** | Type B (Module 4) | `Cemsamy.AspNetCore.RateLimitingPolicyPack` | `RateLimitingPolicyPackOptions` + `ValidateOnStart()`, spoof-safe partitioning (`RemoteIpAddress` only, IPv4-mapped IPv6 unwrap + IPv6 `/64` subnet normalization, authenticated user claim), bounded partition cardinality cap, RFC 9457 `429` `application/problem+json` with `Retry-After` & W3C `traceId`, bounded queues (`QueueLimit = 0` safe defaults), XML docs, xUnit + `TestServer` tests, updated module `README.md` | `python3 scripts/verify_v2_hardening.py --gate 4 --with-tests` |
| **Etappe 5** | Type B (Module 5) | `Cemsamy.AspNetCore.ResilientHttpClientPack` | `ResilientHttpClientPackOptions` + `ResilientHttpClientOptions` + `ValidateOnStart()`, resilience profiles (`Standard`, `FastFail`, `BackgroundJob`), idempotency-safe retry predicate via `Context.GetRequestMessage()` (no blind `POST`/`PATCH` retry), strict timeout hierarchy (`AttemptTimeout < TotalRequestTimeout`, `SamplingDuration >= 2 * AttemptTimeout`), jittered exponential backoff, bounded `Retry-After` honoring, `SocketsHttpHandler` (`PooledConnectionLifetime`, `UseCookies = false`, `AllowAutoRedirect = false`), anti-stacking handler replacement, XML docs, xUnit + mock-handler/`TestServer` tests, updated module `README.md` | `python3 scripts/verify_v2_hardening.py --gate 5 --with-tests` |
| **Etappe 6** | Type A (Release Gate) | Docs, Changelog & CI/CD Hardening | Updated root `README.md`, `CHANGELOG.md` (`1.0.0` -> `2.0.0` + Breaking Changes & Migration Guide), new `.github/workflows/ci.yml`, hardened `.github/workflows/publish.yml` with mandatory `dotnet test` gate, full `dotnet build/test/pack -c Release` & oracle end-to-end verification | `python3 scripts/verify_v2_hardening.py --all --with-tests` |

### Per-Node Loop (Etappes 0–6)

1. `coordinator` spawns a scoped `producer` subagent for Etappe `N`.
2. `producer` implements changes strictly inside Etappe `N`'s allowed paths and reports summary.
3. `coordinator` spawns an independent `verifier` subagent for Etappe `N`.
4. `verifier` checks:
   - Anti-Cheat-Lock: `git diff -- docs/specs/ scripts/verify_v2_hardening.py .agents/` is `0` bytes.
   - Oracle gate `python3 scripts/verify_v2_hardening.py --gate N --with-tests` exits `0`.
5. If `FAIL`: loop back to `producer` with exact oracle failure IDs.
6. If `PASS`: `coordinator` creates one clean Conventional Commit for Etappe `N` and advances to Etappe `N+1`.

### Completion Condition

Phase B terminates ONLY when:
- Etappes `0` through `6` are committed cleanly on `feat/v2-production-hardening`.
- An independent final `verifier` confirms `python3 scripts/verify_v2_hardening.py --all --with-tests` returns `exit 0`.
- All 5 `.nupkg` and `.snupkg` packages exist cleanly at version `2.0.0` in a temporary pack verification directory (cleaned afterwards so `git status` is clean).
- Zero `git push`, `git tag`, or `dotnet nuget push` executed.
