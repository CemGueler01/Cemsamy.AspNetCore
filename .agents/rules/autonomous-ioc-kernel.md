# Autonomous Inversion-of-Control (IoC) Execution Kernel

This rule defines the deterministic, role-separated execution engine for multi-stage `.NET 10` engineering work in `Cemsamy.AspNetCore`.

## 1. Architectural Roles (Strict Separation of Concerns)

Every autonomous feature or hardening effort MUST separate responsibilities across three non-overlapping roles:

1. **`coordinator` (Orchestrator — Main Session):**
   - Owns the `IWorkGraph`, stage ordering, branch management, and atomic commits.
   - Dispatches isolated `producer` and `verifier` subagents per work node.
   - NEVER self-certifies production code without an independent `verifier` pass backed by the `IOracle`.
   - NEVER edits locked contract or oracle files during Phase B.

2. **`producer` (Implementation Subagent — Scoped Write Access):**
   - Assigned strictly to one `IWorkGraph` node (e.g., one NuGet module + its corresponding xUnit test project + its module `README.md`).
   - Implements requirements strictly according to `ISpecContract` (`docs/specs/*-design.md` and `docs/specs/*_contracts.json`).
   - MUST NOT modify files outside its assigned node boundary.
   - MUST NOT edit `.agents/`, `docs/specs/`, or `scripts/verify_*.py`.

3. **`verifier` (Independent Gatekeeper Subagent — Read-Only + Verification Execution):**
   - Runs in a fresh, isolated subagent context with zero shared implementation bias.
   - Executes `IOracle` (`scripts/verify_*.py`), `dotnet build`, `dotnet test`, `dotnet pack`, and `git diff` boundary checks.
   - Returns a binary verdict: `PASS` or `FAIL` with exact file/line evidence and failing oracle check IDs.
   - NEVER modifies source files, specs, or oracle scripts.

## 2. Read-Only Contract & Oracle Lock (Anti-Cheat-Lock)

Once Phase A completes and commits the specification contract (`ISpecContract`) and verification oracle (`IOracle`):

- **Locked Paths in Phase B:**
  - `docs/specs/v2_hardening-design.md`
  - `docs/specs/v2_hardening_contracts.json`
  - `scripts/verify_v2_hardening.py`
  - `.agents/rules/*`
  - `.agents/workflows/*`
- **Anti-Cheat Rule:** Neither the `coordinator` nor any `producer` may weaken, bypass, suppress, or modify any contract invariant, analyzer rule, or oracle check to make a failing gate pass.
- **No Warning/Rule Suppression Escapes:** Adding `#pragma warning disable`, `<NoWarn>` (especially `CS1591` or security analyzers `CA*`/`SYSLIB*`), `[SuppressMessage]` without explicit contract approval, or skipping tests (`[Fact(Skip=...)]`) is a hard `FAIL`.
- **Exception Path:** If a genuine specification defect is discovered during Phase B, execution MUST halt and escalate to the human user for explicit contract amendment before any locked file is touched.

## 3. Binary Verification Oracle (`IOracle`) Contract

- Every gate MUST be verified by a deterministic, machine-executable script (`scripts/verify_*.py`) returning strictly:
  - `exit 0` (`PASS`) — all required static, security, test, and packaging invariants satisfied.
  - `exit 1` (`FAIL`) — at least one invariant violated, printing structured diagnostic IDs and file paths.
- Before Phase B begins, the oracle MUST prove sensitivity and specificity via `--self-test` (`100% PASS` across synthetic positive and negative fixtures) AND prove real-world detection via a baseline run against unmodified `v1.0.0` (expected baseline failures documented).

## 4. `IWorkGraph` Execution Semantics & Atomic Commits

Work graphs are classified by dependency structure:
- **Type A (Sequential Foundation / Gate):** Nodes that modify shared build/solution/CI/release infrastructure (`Directory.Build.props`, `Directory.Packages.props`, `Cemsamy.AspNetCore.sln`, `.github/workflows/`, root `README.md`, `CHANGELOG.md`). Executed strictly sequentially.
- **Type B (Parallelizable Module Nodes):** Independent NuGet packages under `src/<Module>` with isolated `tests/<Module>.Tests` projects that share zero inter-module source edits. Each node follows the cycle:
  1. `producer` implements contract changes + unit/TestServer tests + module `README.md`.
  2. `verifier` runs `IOracle --gate <N>` + `dotnet build/test` + scope diff check.
  3. On `FAIL`: `producer` fixes all reported issues; `verifier` re-runs.
  4. On `PASS`: `coordinator` creates **one atomic Conventional Commit** for that node (e.g., `feat(api-shield): harden headers, options, and compression for v2.0.0`).

## 5. Git & Release Safety Invariants

- Never execute `git push`, `git tag`, `git reset --hard`, or `dotnet nuget push` without explicit user authorization in the current session.
- All work stays on the designated feature branch (`feat/v2-production-hardening`) until human review and sign-off.
- Every commit MUST leave the solution in a clean, buildable state without untracked build artifacts (`bin/`, `obj/`, `artifacts/`, `TestResults/`).
