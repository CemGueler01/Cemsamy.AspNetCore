#!/usr/bin/env python3
"""
Deterministic Verification Oracle (IOracle) for Cemsamy.AspNetCore v2.0.0 Production Hardening.

Returns strictly:
  exit 0 -> PASS
  exit 1 -> FAIL (with exact diagnostic IDs, file paths, and line numbers)

Modes:
  --all                 Validate all gates (0..6) statically (default)
  --gate <0..6>         Validate specific gate(s) (repeatable)
  --with-tests          Additionally run dotnet build/test (and dotnet pack + nupkg inspection for gate 6 / --all)
  --baseline            Run full static audit (0..6) with baseline summary formatting
  --self-test           Run synthetic positive (POS_*) and negative (NEG_*) oracle self-tests (must be 100% PASS)
  --json                Emit machine-readable JSON report
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_CONTRACT_PATH = DEFAULT_REPO_ROOT / "docs" / "specs" / "v2_hardening_contracts.json"


@dataclass
class Violation:
    gate: str
    rule_id: str
    path: str
    line: int | None
    message: str


def strip_csharp_comments(source: str) -> str:
    """
    Strip C# // and /* ... */ comments while preserving string/char/raw-string literals
    and exact newline positions (1-to-1 line number mapping).
    """
    out: list[str] = []
    n = len(source)
    i = 0

    while i < n:
        ch = source[i]

        # Raw string literals (3+ consecutive quotes, optionally prefixed with $+)
        if ch == '"' and i + 2 < n and source[i : i + 3] == '"""':
            quote_count = 0
            j = i
            while j < n and source[j] == '"':
                quote_count += 1
                j += 1
            delimiter = '"' * quote_count
            end = source.find(delimiter, j)
            if end == -1:
                out.append(source[i:])
                break
            out.append(source[i : end + quote_count])
            i = end + quote_count
            continue

        # Verbatim string @"..." or $@"..." or @$"..."
        if (
            (ch == '@' and i + 1 < n and source[i + 1] == '"')
            or (ch == '$' and i + 2 < n and source[i + 1 : i + 3] == '@"')
            or (ch == '@' and i + 2 < n and source[i + 1 : i + 3] == '$"')
        ):
            start = i
            i += 2 if source[i + 1] == '"' else 3
            while i < n:
                if source[i] == '"':
                    if i + 1 < n and source[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(source[start:i])
            continue

        # Regular or interpolated string "..."
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if source[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            out.append(source[start:i])
            continue

        # Char literal '...'
        if ch == "'":
            start = i
            i += 1
            while i < n:
                if source[i] == '\\' and i + 1 < n:
                    i += 2
                    continue
                if source[i] == "'":
                    i += 1
                    break
                i += 1
            out.append(source[start:i])
            continue

        # Single-line comment // ...
        if ch == '/' and i + 1 < n and source[i + 1] == '/':
            i += 2
            while i < n and source[i] != '\n':
                i += 1
            continue

        # Multi-line comment /* ... */
        if ch == '/' and i + 1 < n and source[i + 1] == '*':
            i += 2
            while i < n:
                if source[i] == '*' and i + 1 < n and source[i + 1] == '/':
                    i += 2
                    break
                if source[i] == '\n':
                    out.append('\n')
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def offset_to_line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def load_contract(contract_path: Path) -> dict[str, Any]:
    with contract_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def parse_xml_properties(xml_path: Path) -> dict[str, str]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    props: dict[str, str] = {}
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if elem.tag.endswith("PropertyGroup") or tag == "PropertyGroup":
            for child in elem:
                child_tag = child.tag.split("}", 1)[-1]
                if child.text is not None:
                    props[child_tag] = child.text.strip()
    return props


def parse_package_versions(xml_path: Path) -> dict[str, str]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    versions: dict[str, str] = {}
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag == "PackageVersion":
            inc = elem.attrib.get("Include")
            ver = elem.attrib.get("Version", "")
            if inc:
                versions[inc] = ver
    return versions


def collect_cs_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    result: list[Path] = []
    for path in sorted(directory.rglob("*.cs")):
        parts = set(path.relative_to(directory).parts)
        if "obj" in parts or "bin" in parts:
            continue
        result.append(path)
    return result


def check_package_csproj(
    repo: Path,
    package_name: str,
    target_version: str,
    root_version: str | None,
    gate_id: str,
    violations: list[Violation],
) -> None:
    csproj_rel = Path("src") / package_name / f"{package_name}.csproj"
    csproj_path = repo / csproj_rel
    if not csproj_path.is_file():
        violations.append(
            Violation(gate_id, "PKG-CSPROJ-MISSING", str(csproj_rel), None, f"Missing project file {csproj_rel}.")
        )
        return

    raw = csproj_path.read_text(encoding="utf-8")
    if re.search(r"CS1591", raw):
        violations.append(
            Violation(
                gate_id,
                "PKG-NO-CS1591",
                str(csproj_rel),
                None,
                f"{csproj_rel} must not suppress CS1591 XML doc warnings.",
            )
        )

    try:
        props = parse_xml_properties(csproj_path)
    except ET.ParseError as exc:
        violations.append(
            Violation(gate_id, "PKG-XML-INVALID", str(csproj_rel), None, f"Invalid XML in {csproj_rel}: {exc}")
        )
        return

    effective_version = props.get("Version") or root_version
    if effective_version != target_version:
        violations.append(
            Violation(
                gate_id,
                "PKG-VERSION-MISMATCH",
                str(csproj_rel),
                None,
                f"Effective package version is '{effective_version}', expected '{target_version}'.",
            )
        )

    if props.get("PackageReadmeFile") != "README.md":
        violations.append(
            Violation(
                gate_id,
                "PKG-README-META",
                str(csproj_rel),
                None,
                "Project must set <PackageReadmeFile>README.md</PackageReadmeFile>.",
            )
        )

    readme_rel = Path("src") / package_name / "README.md"
    if not (repo / readme_rel).is_file():
        violations.append(
            Violation(gate_id, "PKG-README-MISSING", str(readme_rel), None, f"Missing module README {readme_rel}.")
        )


def check_gate_0(repo: Path, contract: dict[str, Any], violations: list[Violation]) -> None:
    gate = contract["gates"]["0"]
    gate_id = "0"
    target_version = contract["target_version"]

    # 1. Directory.Build.props
    dbp_cfg = gate["directory_build_props"]
    dbp_path = repo / dbp_cfg["path"]
    root_version: str | None = None
    if not dbp_path.is_file():
        violations.append(
            Violation(gate_id, "FND-DBP-MISSING", dbp_cfg["path"], None, "Missing Directory.Build.props.")
        )
    else:
        raw = dbp_path.read_text(encoding="utf-8")
        try:
            props = parse_xml_properties(dbp_path)
            root_version = props.get("Version")
            for prop_name, expected_val in dbp_cfg["required_xml_properties"].items():
                actual_val = props.get(prop_name)
                if actual_val != expected_val:
                    violations.append(
                        Violation(
                            gate_id,
                            f"FND-PROP-{prop_name}",
                            dbp_cfg["path"],
                            None,
                            f"Expected <{prop_name}>{expected_val}</{prop_name}>, found '{actual_val}'.",
                        )
                    )
        except ET.ParseError as exc:
            violations.append(
                Violation(gate_id, "FND-DBP-XML-INVALID", dbp_cfg["path"], None, f"XML parse error: {exc}")
            )

        for rule in dbp_cfg.get("forbidden_regexes", []):
            m = re.search(rule["regex"], raw)
            if m:
                violations.append(
                    Violation(
                        gate_id,
                        rule["id"],
                        dbp_cfg["path"],
                        offset_to_line(raw, m.start()),
                        rule["message"],
                    )
                )

    # 2. Directory.Packages.props
    dpp_cfg = gate["directory_packages_props"]
    dpp_path = repo / dpp_cfg["path"]
    if not dpp_path.is_file():
        violations.append(
            Violation(gate_id, "FND-DPP-MISSING", dpp_cfg["path"], None, "Missing Directory.Packages.props.")
        )
    else:
        try:
            pkg_versions = parse_package_versions(dpp_path)
            for req_pkg in dpp_cfg["required_package_versions"]:
                if req_pkg not in pkg_versions:
                    violations.append(
                        Violation(
                            gate_id,
                            f"FND-PKG-{req_pkg}",
                            dpp_cfg["path"],
                            None,
                            f"Directory.Packages.props must declare <PackageVersion Include=\"{req_pkg}\" ... />.",
                        )
                    )
        except ET.ParseError as exc:
            violations.append(
                Violation(gate_id, "FND-DPP-XML-INVALID", dpp_cfg["path"], None, f"XML parse error: {exc}")
            )

    # 3. Effective version == 2.0.0 and no CS1591 across all 5 packages
    for pkg in contract["packages"]:
        check_package_csproj(repo, pkg, target_version, root_version, gate_id, violations)

    # 4. Required scaffolding files
    for req_file in gate.get("required_files", []):
        if not (repo / req_file).is_file():
            violations.append(
                Violation(gate_id, "FND-FILE-MISSING", req_file, None, f"Required foundation file missing: {req_file}.")
            )

    # 5. Required test projects exist and are referenced in solution
    sln_path = repo / "Cemsamy.AspNetCore.sln"
    sln_text = sln_path.read_text(encoding="utf-8") if sln_path.is_file() else ""
    if not sln_path.is_file():
        violations.append(Violation(gate_id, "FND-SLN-MISSING", "Cemsamy.AspNetCore.sln", None, "Missing solution file."))

    for test_proj in gate.get("required_test_projects", []):
        if not (repo / test_proj).is_file():
            violations.append(
                Violation(
                    gate_id,
                    "FND-TESTPROJ-MISSING",
                    test_proj,
                    None,
                    f"Missing test project: {test_proj}.",
                )
            )
        proj_win = test_proj.replace("/", "\\")
        if sln_text and (test_proj not in sln_text and proj_win not in sln_text):
            violations.append(
                Violation(
                    gate_id,
                    "FND-SLN-UNREFERENCED",
                    "Cemsamy.AspNetCore.sln",
                    None,
                    f"Test project '{test_proj}' is not registered in Cemsamy.AspNetCore.sln.",
                )
            )


def check_module_gate(repo: Path, contract: dict[str, Any], gate_id: str, violations: list[Violation]) -> None:
    gate = contract["gates"][gate_id]
    module_name = gate["module"]
    src_dir = repo / gate["src_dir"]
    test_dir = repo / gate["test_dir"]

    # Determine root version for csproj verification
    dbp_path = repo / "Directory.Build.props"
    root_version = None
    if dbp_path.is_file():
        try:
            root_version = parse_xml_properties(dbp_path).get("Version")
        except ET.ParseError:
            root_version = None

    check_package_csproj(repo, module_name, contract["target_version"], root_version, gate_id, violations)

    cs_files = collect_cs_files(src_dir)
    if not cs_files:
        violations.append(
            Violation(gate_id, "MOD-NO-SRC", gate["src_dir"], None, f"No .cs source files found in {gate['src_dir']}.")
        )
        return

    stripped_by_file: dict[Path, str] = {}
    raw_by_file: dict[Path, str] = {}
    for cs in cs_files:
        raw = cs.read_text(encoding="utf-8")
        raw_by_file[cs] = raw
        stripped_by_file[cs] = strip_csharp_comments(raw)

    combined_stripped = "\n".join(stripped_by_file.values())

    # Forbidden patterns per file (on comment-stripped code)
    for rule in gate.get("forbidden_patterns", []):
        pattern = re.compile(rule["regex"], re.MULTILINE)
        for cs, stripped in stripped_by_file.items():
            for match in pattern.finditer(stripped):
                violations.append(
                    Violation(
                        gate_id,
                        rule["id"],
                        str(cs.relative_to(repo)),
                        offset_to_line(stripped, match.start()),
                        rule["message"],
                    )
                )

    # Global src forbidden patterns (run on RAW text so #pragma directives are caught!)
    for rule in contract.get("global_forbidden_patterns", []):
        if rule["scope"] != "src":
            continue
        pattern = re.compile(rule["regex"], re.MULTILINE)
        for cs, raw in raw_by_file.items():
            for match in pattern.finditer(raw):
                violations.append(
                    Violation(
                        gate_id,
                        rule["id"],
                        str(cs.relative_to(repo)),
                        offset_to_line(raw, match.start()),
                        rule["message"],
                    )
                )

    # Required patterns across module sources (on comment-stripped code)
    for rule in gate.get("required_patterns", []):
        if not re.search(rule["regex"], combined_stripped, re.MULTILINE):
            violations.append(
                Violation(
                    gate_id,
                    rule["id"],
                    gate["src_dir"],
                    None,
                    rule["message"],
                )
            )

    # Test project static checks
    test_csproj = test_dir / f"{module_name}.Tests.csproj"
    if not test_csproj.is_file():
        violations.append(
            Violation(
                gate_id,
                "MOD-TESTPROJ-MISSING",
                str(test_csproj.relative_to(repo)),
                None,
                f"Test project missing for {module_name}.",
            )
        )
        return

    test_cs_files = collect_cs_files(test_dir)
    if not test_cs_files:
        violations.append(
            Violation(
                gate_id,
                "MOD-NO-TESTS",
                gate["test_dir"],
                None,
                f"No .cs test files found under {gate['test_dir']}.",
            )
        )
        return

    test_combined_stripped = ""
    for tcs in test_cs_files:
        raw = tcs.read_text(encoding="utf-8")
        stripped = strip_csharp_comments(raw)
        test_combined_stripped += "\n" + stripped
        for rule in contract.get("global_forbidden_patterns", []):
            if rule["scope"] != "tests":
                continue
            for match in re.finditer(rule["regex"], stripped, re.MULTILINE):
                violations.append(
                    Violation(
                        gate_id,
                        rule["id"],
                        str(tcs.relative_to(repo)),
                        offset_to_line(stripped, match.start()),
                        rule["message"],
                    )
                )

    if not re.search(r"\[(Fact|Theory)\b", test_combined_stripped):
        violations.append(
            Violation(
                gate_id,
                "MOD-NO-XUNIT-FACTS",
                gate["test_dir"],
                None,
                f"No xUnit [Fact] or [Theory] tests found in {gate['test_dir']}.",
            )
        )

    if gate.get("require_test_server", False):
        if not re.search(r"\b(TestServer|WebApplicationFactory|UseTestServer)\b", test_combined_stripped):
            violations.append(
                Violation(
                    gate_id,
                    "MOD-NO-TESTSERVER",
                    gate["test_dir"],
                    None,
                    f"Module {module_name} requires ASP.NET Core TestServer / WebApplicationFactory HTTP integration tests.",
                )
            )


def check_gate_6(repo: Path, contract: dict[str, Any], violations: list[Violation]) -> None:
    gate = contract["gates"]["6"]
    gate_id = "6"

    # 1. CHANGELOG.md
    cl_cfg = gate["changelog"]
    cl_path = repo / cl_cfg["path"]
    if not cl_path.is_file():
        violations.append(
            Violation(gate_id, "REL-CHANGELOG-MISSING", cl_cfg["path"], None, "Missing CHANGELOG.md at repo root.")
        )
    else:
        cl_text = cl_path.read_text(encoding="utf-8")
        for rule in cl_cfg["required_regexes"]:
            if not re.search(rule["regex"], cl_text):
                violations.append(Violation(gate_id, rule["id"], cl_cfg["path"], None, rule["message"]))

    # 2. Root README.md
    rm_cfg = gate["root_readme"]
    rm_path = repo / rm_cfg["path"]
    if not rm_path.is_file():
        violations.append(Violation(gate_id, "REL-README-MISSING", rm_cfg["path"], None, "Missing root README.md."))
    else:
        rm_text = rm_path.read_text(encoding="utf-8")
        for rule in rm_cfg.get("required_regexes", []):
            if not re.search(rule["regex"], rm_text):
                violations.append(Violation(gate_id, rule["id"], rm_cfg["path"], None, rule["message"]))
        for rule in rm_cfg.get("forbidden_regexes", []):
            m = re.search(rule["regex"], rm_text)
            if m:
                violations.append(
                    Violation(
                        gate_id,
                        rule["id"],
                        rm_cfg["path"],
                        offset_to_line(rm_text, m.start()),
                        rule["message"],
                    )
                )

    # 3. CI workflow (.github/workflows/ci.yml)
    wf_cfg = gate["workflows"]
    ci_path = repo / wf_cfg["ci_path"]
    if not ci_path.is_file():
        violations.append(
            Violation(
                gate_id,
                "CI-WORKFLOW-MISSING",
                wf_cfg["ci_path"],
                None,
                "Missing CI workflow .github/workflows/ci.yml.",
            )
        )
    else:
        ci_text = ci_path.read_text(encoding="utf-8")
        for rule in wf_cfg["ci_required_regexes"]:
            if not re.search(rule["regex"], ci_text):
                violations.append(Violation(gate_id, rule["id"], wf_cfg["ci_path"], None, rule["message"]))

    # 4. Publish workflow (.github/workflows/publish.yml) ordering: build -> test -> pack -> push
    pub_path = repo / wf_cfg["publish_path"]
    if not pub_path.is_file():
        violations.append(
            Violation(
                gate_id,
                "PUB-WORKFLOW-MISSING",
                wf_cfg["publish_path"],
                None,
                "Missing publish workflow .github/workflows/publish.yml.",
            )
        )
    else:
        pub_text = pub_path.read_text(encoding="utf-8")
        positions: list[tuple[str, int]] = []
        missing_any = False
        for cmd in wf_cfg["publish_required_order"]:
            m = re.search(re.escape(cmd).replace(r"\ ", r"\s+"), pub_text)
            if not m:
                missing_any = True
                violations.append(
                    Violation(
                        gate_id,
                        "PUB-ORDER-MISSING",
                        wf_cfg["publish_path"],
                        None,
                        f"Publish workflow must contain mandatory '{cmd}' step.",
                    )
                )
            else:
                positions.append((cmd, m.start()))
        if not missing_any:
            for idx in range(len(positions) - 1):
                prev_cmd, prev_pos = positions[idx]
                next_cmd, next_pos = positions[idx + 1]
                if prev_pos >= next_pos:
                    violations.append(
                        Violation(
                            gate_id,
                            "PUB-ORDER-VIOLATION",
                            wf_cfg["publish_path"],
                            offset_to_line(pub_text, next_pos),
                            f"Publish workflow order violation: '{prev_cmd}' must appear BEFORE '{next_cmd}'.",
                        )
                    )


def inspect_packed_artifacts(
    artifacts_dir: Path,
    packages: list[str],
    target_version: str,
    target_framework: str,
    gate_id: str,
    violations: list[Violation],
) -> None:
    for pkg in packages:
        nupkg = artifacts_dir / f"{pkg}.{target_version}.nupkg"
        snupkg = artifacts_dir / f"{pkg}.{target_version}.snupkg"

        if not nupkg.is_file():
            violations.append(
                Violation(gate_id, "PACK-NUPKG-MISSING", str(nupkg.name), None, f"Missing expected {nupkg.name}.")
            )
            continue

        if not snupkg.is_file():
            violations.append(
                Violation(gate_id, "PACK-SNUPKG-MISSING", str(snupkg.name), None, f"Missing symbol package {snupkg.name}.")
            )

        try:
            with zipfile.ZipFile(nupkg, "r") as zf:
                names = set(zf.namelist())
                if "README.md" not in names:
                    violations.append(
                        Violation(gate_id, "PACK-README-MISSING", nupkg.name, None, f"{nupkg.name} lacks embedded README.md.")
                    )
                dll_entry = f"lib/{target_framework}/{pkg}.dll"
                if dll_entry not in names:
                    violations.append(
                        Violation(gate_id, "PACK-DLL-MISSING", nupkg.name, None, f"{nupkg.name} lacks {dll_entry}.")
                    )
                xml_entry = f"lib/{target_framework}/{pkg}.xml"
                if xml_entry not in names:
                    violations.append(
                        Violation(gate_id, "PACK-XML-MISSING", nupkg.name, None, f"{nupkg.name} lacks {xml_entry}.")
                    )
                else:
                    xml_content = zf.read(xml_entry).decode("utf-8", errors="replace")
                    if "<member " not in xml_content:
                        violations.append(
                            Violation(
                                gate_id,
                                "PACK-XML-EMPTY",
                                nupkg.name,
                                None,
                                f"{xml_entry} inside {nupkg.name} has no documented <member> entries.",
                            )
                        )
        except zipfile.BadZipFile as exc:
            violations.append(
                Violation(gate_id, "PACK-NUPKG-CORRUPT", nupkg.name, None, f"Corrupt nupkg archive: {exc}")
            )


def run_dotnet_checks(
    repo: Path,
    contract: dict[str, Any],
    gates: list[str],
    violations: list[Violation],
) -> None:
    def exec_cmd(cmd: list[str], gate_id: str, rule_id: str) -> subprocess.CompletedProcess[str] | None:
        try:
            proc = subprocess.run(cmd, cwd=repo, capture_output=True, text=True, check=False)
        except FileNotFoundError:
            violations.append(
                Violation(gate_id, f"{rule_id}-NO-DOTNET", "dotnet", None, "dotnet CLI not found on PATH.")
            )
            return None
        if proc.returncode != 0:
            snippet = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-15:]
            violations.append(
                Violation(
                    gate_id,
                    rule_id,
                    " ".join(cmd),
                    None,
                    f"Command failed (exit {proc.returncode}): {' | '.join(snippet)}",
                )
            )
        return proc

    run_full_solution = "0" in gates or "6" in gates or len(gates) > 1
    if run_full_solution:
        build_proc = exec_cmd(
            ["dotnet", "build", "Cemsamy.AspNetCore.sln", "-c", "Release"],
            "6" if "6" in gates else "0",
            "DOTNET-BUILD-FAIL",
        )
        if build_proc and build_proc.returncode == 0:
            exec_cmd(
                ["dotnet", "test", "Cemsamy.AspNetCore.sln", "-c", "Release", "--no-build"],
                "6" if "6" in gates else "0",
                "DOTNET-TEST-FAIL",
            )
    else:
        # Single module gate 1..5
        gate_id = gates[0]
        gate = contract["gates"][gate_id]
        test_proj = Path(gate["test_dir"]) / f"{gate['module']}.Tests.csproj"
        build_proc = exec_cmd(["dotnet", "build", str(test_proj), "-c", "Release"], gate_id, "DOTNET-BUILD-FAIL")
        if build_proc and build_proc.returncode == 0:
            exec_cmd(
                ["dotnet", "test", str(test_proj), "-c", "Release", "--no-build"],
                gate_id,
                "DOTNET-TEST-FAIL",
            )

    if "6" in gates:
        with tempfile.TemporaryDirectory(prefix="cemsamy-pack-verify-") as tmpdir:
            pack_dir = Path(tmpdir)
            pack_ok = True
            for pkg in contract["packages"]:
                proj = f"src/{pkg}/{pkg}.csproj"
                proc = exec_cmd(
                    ["dotnet", "pack", proj, "-c", "Release", "--no-build", "-o", str(pack_dir)],
                    "6",
                    "DOTNET-PACK-FAIL",
                )
                if not proc or proc.returncode != 0:
                    pack_ok = False
            if pack_ok:
                inspect_packed_artifacts(
                    pack_dir,
                    contract["packages"],
                    contract["target_version"],
                    contract["target_framework"],
                    "6",
                    violations,
                )


def run_static_gates(repo: Path, contract: dict[str, Any], gates: list[str]) -> list[Violation]:
    violations: list[Violation] = []
    for g in gates:
        if g == "0":
            check_gate_0(repo, contract, violations)
        elif g in {"1", "2", "3", "4", "5"}:
            check_module_gate(repo, contract, g, violations)
        elif g == "6":
            check_gate_6(repo, contract, violations)
        else:
            violations.append(Violation(g, "ORACLE-UNKNOWN-GATE", "", None, f"Unknown gate '{g}'."))
    return violations


# =============================================================================
# SYNTHETIC --self-test HARNESS (POS_01..POS_08 & NEG_01..NEG_21)
# =============================================================================

def _write(base: Path, rel: str, content: str) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def build_valid_v2_fixture(root: Path) -> None:
    """Create a complete synthetic v2.0.0 repository that satisfies all static invariants (Gates 0..6)."""
    _write(
        root,
        "Directory.Build.props",
        """<Project>
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <Version>2.0.0</Version>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <EnableNETAnalyzers>true</EnableNETAnalyzers>
    <AnalysisLevel>latest-recommended</AnalysisLevel>
    <EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>
    <GenerateDocumentationFile>true</GenerateDocumentationFile>
    <Deterministic>true</Deterministic>
    <IncludeSymbols>true</IncludeSymbols>
    <SymbolPackageFormat>snupkg</SymbolPackageFormat>
    <PublishRepositoryUrl>true</PublishRepositoryUrl>
    <EmbedUntrackedSources>true</EmbedUntrackedSources>
  </PropertyGroup>
</Project>
""",
    )
    _write(
        root,
        "Directory.Packages.props",
        """<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Microsoft.SourceLink.GitHub" Version="8.0.0" />
    <PackageVersion Include="Microsoft.NET.Test.Sdk" Version="17.14.0" />
    <PackageVersion Include="xunit" Version="2.9.3" />
    <PackageVersion Include="Microsoft.AspNetCore.TestHost" Version="10.0.5" />
    <PackageVersion Include="Microsoft.Extensions.TimeProvider.Testing" Version="10.4.0" />
  </ItemGroup>
</Project>
""",
    )
    _write(root, "tests/Directory.Build.props", "<Project><PropertyGroup><IsPackable>false</IsPackable></PropertyGroup></Project>\n")

    packages = [
        "Cemsamy.AspNetCore.ApiShieldPack",
        "Cemsamy.AspNetCore.JwtSecurityCore",
        "Cemsamy.AspNetCore.TokenRevocationKit",
        "Cemsamy.AspNetCore.RateLimitingPolicyPack",
        "Cemsamy.AspNetCore.ResilientHttpClientPack",
    ]
    sln_lines = ["Microsoft Visual Studio Solution File, Format Version 12.00"]
    for pkg in packages:
        _write(
            root,
            f"src/{pkg}/{pkg}.csproj",
            f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <PackageId>{pkg}</PackageId>
    <PackageReadmeFile>README.md</PackageReadmeFile>
  </PropertyGroup>
</Project>
""",
        )
        _write(root, f"src/{pkg}/README.md", f"# {pkg} v2.0.0\n")
        _write(
            root,
            f"tests/{pkg}.Tests/{pkg}.Tests.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>\n",
        )
        _write(
            root,
            f"tests/{pkg}.Tests/SmokeTests.cs",
            f"using Microsoft.AspNetCore.TestHost;\nusing Xunit;\npublic sealed class SmokeTests {{ [Fact] public void Works() {{ _ = typeof(TestServer); }} }}\n",
        )
        sln_lines.append(f'Project("{{FAE}}") = "{pkg}.Tests", "tests\\{pkg}.Tests\\{pkg}.Tests.csproj", "{{000}}"')
    _write(root, "Cemsamy.AspNetCore.sln", "\n".join(sln_lines) + "\n")

    # Module 1: ApiShieldPack (includes XML comment with forbidden-looking doc text to verify comment stripping!)
    _write(
        root,
        "src/Cemsamy.AspNetCore.ApiShieldPack/ApiShieldPack.cs",
        """using System.Diagnostics;
using Microsoft.Extensions.Options;
namespace Cemsamy.AspNetCore.ApiShieldPack;

/// <summary>
/// Note in comment: NEVER set EnableForHttps = true unconditionally or 1; mode=block or urn:cemsamy: here!
/// </summary>
public sealed class ApiShieldPackOptions
{
    public bool EnableForHttps { get; set; } = false;
    public string? XXssProtection { get; set; } = "0";
}

internal sealed class ApiShieldPackOptionsValidator : IValidateOptions<ApiShieldPackOptions>
{
    public ValidateOptionsResult Validate(string? name, ApiShieldPackOptions options) => ValidateOptionsResult.Success;
}

internal sealed class SecurityHeadersMiddleware
{
    public void Apply(HttpContext ctx)
    {
        ctx.Response.OnStarting(() => { _ = ctx.Request.Path.StartsWithSegments("/swagger", StringComparison.OrdinalIgnoreCase); return Task.CompletedTask; });
    }
}

public static class Extensions
{
    public static IServiceCollection AddApiShieldPack(this IServiceCollection services)
    {
        services.AddOptions<ApiShieldPackOptions>().ValidateOnStart();
        services.AddProblemDetails(o => o.CustomizeProblemDetails = c => c.ProblemDetails.Extensions["traceId"] = Activity.Current?.Id ?? c.HttpContext.TraceIdentifier);
        return services;
    }
}
""",
    )

    # Module 2: JwtSecurityCore
    _write(
        root,
        "src/Cemsamy.AspNetCore.JwtSecurityCore/JwtSecurityCore.cs",
        """using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
namespace Cemsamy.AspNetCore.JwtSecurityCore;

public sealed class JwtSecurityOptions { public string SecretKey { get; set; } = string.Empty; }
public sealed class Argon2Options { public int MemorySizeKiB { get; set; } = 19_456; }
internal sealed class JwtValidator : IValidateOptions<JwtSecurityOptions>
{
    public ValidateOptionsResult Validate(string? name, JwtSecurityOptions o) =>
        Encoding.UTF8.GetByteCount(o.SecretKey) >= 32 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail("short");
}
internal sealed class Argon2Validator : IValidateOptions<Argon2Options>
{
    public ValidateOptionsResult Validate(string? name, Argon2Options o) => ValidateOptionsResult.Success;
}
public interface IPasswordHasher {}
public interface IJwtTokenService {}
public sealed class Argon2PasswordHasher : IPasswordHasher
{
    private readonly SemaphoreSlim _gate = new(4, 4);
    public bool Compare(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) => CryptographicOperations.FixedTimeEquals(a, b);
}
public sealed class JwtTokenService(TimeProvider timeProvider) : IJwtTokenService
{
    private readonly JsonWebTokenHandler _handler = new();
    public TokenValidationParameters CreateParams() => new() { ValidAlgorithms = [SecurityAlgorithms.HmacSha256] };
    public string JtiName => JwtRegisteredClaimNames.Jti;
}
public static class Extensions
{
    public static IServiceCollection AddJwtSecurityCore(this IServiceCollection services)
    {
        services.AddOptions<JwtSecurityOptions>().ValidateOnStart();
        services.AddOptions<Argon2Options>().ValidateOnStart();
        services.TryAddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        services.TryAddSingleton<IJwtTokenService, JwtTokenService>();
        return services;
    }
}
""",
    )

    # Module 3: TokenRevocationKit (includes valid FailOpen branch inside FailureMode switch)
    _write(
        root,
        "src/Cemsamy.AspNetCore.TokenRevocationKit/TokenRevocationKit.cs",
        """using System.Security.Cryptography;
using Microsoft.Extensions.Options;
namespace Cemsamy.AspNetCore.TokenRevocationKit;

public enum TokenRevocationFailureMode { FailClosed, FailOpen, Throw }
public sealed class TokenRevocationOptions
{
    public TokenRevocationFailureMode FailureMode { get; set; } = TokenRevocationFailureMode.FailClosed;
    public int MaxInMemoryEntries { get; set; } = 100_000;
}
internal sealed class TokenRevocationValidator : IValidateOptions<TokenRevocationOptions>
{
    public ValidateOptionsResult Validate(string? name, TokenRevocationOptions o) => ValidateOptionsResult.Success;
}
public sealed class RedisTokenBlacklistService(TimeProvider timeProvider, TokenRevocationOptions options, ILogger _logger)
{
    public byte[] Hash(ReadOnlySpan<byte> data) => SHA256.HashData(data);
    public Task<bool> IsBlacklistedAsync(string token, CancellationToken ct)
    {
        try { return Task.FromResult(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Redis unavailable while checking token revocation status.");
            return options.FailureMode switch
            {
                TokenRevocationFailureMode.FailOpen => Task.FromResult(false),
                TokenRevocationFailureMode.FailClosed => Task.FromResult(true),
                _ => throw new InvalidOperationException()
            };
        }
    }
}
public static class Extensions
{
    public static IServiceCollection AddTokenRevocationKit(this IServiceCollection services)
    {
        services.AddOptions<TokenRevocationOptions>().ValidateOnStart();
        return services;
    }
}
""",
    )

    # Module 4: RateLimitingPolicyPack
    _write(
        root,
        "src/Cemsamy.AspNetCore.RateLimitingPolicyPack/RateLimitingPolicyPack.cs",
        """using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.Options;
namespace Cemsamy.AspNetCore.RateLimitingPolicyPack;

public sealed class RateLimitingPolicyPackOptions { public int QueueLimit { get; set; } = 0; }
internal sealed class RateLimitingValidator : IValidateOptions<RateLimitingPolicyPackOptions>
{
    public ValidateOptionsResult Validate(string? name, RateLimitingPolicyPackOptions o) => ValidateOptionsResult.Success;
}
public static class Extensions
{
    public static string Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString();
    public static IServiceCollection AddRateLimitingPolicyPack(this IServiceCollection services)
    {
        services.AddOptions<RateLimitingPolicyPackOptions>().ValidateOnStart();
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (ctx, ct) =>
            {
                if (ctx.HttpContext.Response.HasStarted) return;
                ctx.HttpContext.Response.Headers.CacheControl = "no-store";
                var sec = (long)Math.Ceiling(1.5);
                var trace = Activity.Current?.Id ?? ctx.HttpContext.TraceIdentifier;
                await ctx.HttpContext.Response.WriteAsJsonAsync(new { sec, trace }, options: null, contentType: "application/problem+json", cancellationToken: ct);
            };
        });
        return services;
    }
}
""",
    )

    # Module 5: ResilientHttpClientPack
    _write(
        root,
        "src/Cemsamy.AspNetCore.ResilientHttpClientPack/ResilientHttpClientPack.cs",
        """using Microsoft.Extensions.Options;
namespace Cemsamy.AspNetCore.ResilientHttpClientPack;

public sealed class ResilientHttpClientPackOptions {}
public sealed class ResilientHttpClientOptions
{
    public bool UseCookies { get; set; } = false;
    public bool AllowAutoRedirect { get; set; } = false;
    public TimeSpan PooledConnectionLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan SamplingDuration { get; set; } = TimeSpan.FromSeconds(30);
}
internal sealed class ClientValidator : IValidateOptions<ResilientHttpClientOptions>
{
    public ValidateOptionsResult Validate(string? name, ResilientHttpClientOptions o) => ValidateOptionsResult.Success;
}
public static class Extensions
{
    public static IHttpClientBuilder AddToolkitResilience(this IHttpClientBuilder builder)
    {
        builder.Services.AddOptions<ResilientHttpClientOptions>(builder.Name).ValidateOnStart();
        builder.ConfigureHttpClient(static c => c.Timeout = Timeout.InfiniteTimeSpan);
        builder.AddStandardResilienceHandler(o => o.Retry.DisableForUnsafeHttpMethods());
        return builder;
    }
}
""",
    )

    # Gate 6: CHANGELOG.md, README.md, ci.yml, publish.yml
    _write(
        root,
        "CHANGELOG.md",
        """# Changelog

## [2.0.0] - 2026-11-28

### Breaking Changes
- Hardened defaults across all 5 packages.

### Migration Guide (1.0.0 -> 2.0.0)
- Configure options via appsettings or delegates.

## [1.0.0] - 2026-01-01
- Initial release.
""",
    )
    _write(root, "README.md", "# Cemsamy.AspNetCore\n\nCurrent version: `2.0.0`\n")
    _write(
        root,
        ".github/workflows/ci.yml",
        "name: ci\njobs:\n  build:\n    steps:\n      - run: dotnet build Cemsamy.AspNetCore.sln -c Release\n      - run: dotnet test Cemsamy.AspNetCore.sln -c Release --no-build\n      - run: dotnet pack Cemsamy.AspNetCore.sln -c Release --no-build\n      - run: python3 scripts/verify_v2_hardening.py --all\n",
    )
    _write(
        root,
        ".github/workflows/publish.yml",
        "name: publish\njobs:\n  publish:\n    steps:\n      - run: dotnet build Cemsamy.AspNetCore.sln -c Release\n      - run: dotnet test Cemsamy.AspNetCore.sln -c Release --no-build\n      - run: dotnet pack src/a/a.csproj -c Release --no-build\n      - run: dotnet nuget push artifacts/*.nupkg\n",
    )


def build_synthetic_pack_artifacts(pack_dir: Path, packages: list[str], version: str, tfm: str, corrupt_xml: bool = False) -> None:
    for idx, pkg in enumerate(packages):
        nupkg = pack_dir / f"{pkg}.{version}.nupkg"
        snupkg = pack_dir / f"{pkg}.{version}.snupkg"
        with zipfile.ZipFile(nupkg, "w") as zf:
            zf.writestr("README.md", f"# {pkg}\n")
            zf.writestr(f"lib/{tfm}/{pkg}.dll", b"MZ-synthetic")
            if corrupt_xml and idx == 0:
                zf.writestr(f"lib/{tfm}/{pkg}.xml", "<doc><members></members></doc>")
            else:
                zf.writestr(f"lib/{tfm}/{pkg}.xml", f"<doc><members><member name=\"T:{pkg}.Options\"><summary>Docs</summary></member></members></doc>")
        snupkg.write_bytes(b"PK-synthetic")


def run_self_test(contract: dict[str, Any]) -> int:
    results: list[tuple[str, bool, str]] = []

    def assert_pass(case_id: str, gates: list[str], setup_fn=None) -> None:
        with tempfile.TemporaryDirectory(prefix=f"oracle-{case_id}-") as tmp:
            root = Path(tmp)
            build_valid_v2_fixture(root)
            if setup_fn:
                setup_fn(root)
            v = run_static_gates(root, contract, gates)
            ok = len(v) == 0
            detail = "0 violations" if ok else f"Unexpected violations: {[x.rule_id for x in v]}"
            results.append((case_id, ok, detail))

    def assert_fail(case_id: str, gates: list[str], expected_rule_id: str, mutate_fn) -> None:
        with tempfile.TemporaryDirectory(prefix=f"oracle-{case_id}-") as tmp:
            root = Path(tmp)
            build_valid_v2_fixture(root)
            mutate_fn(root)
            v = run_static_gates(root, contract, gates)
            ids = [x.rule_id for x in v]
            ok = expected_rule_id in ids
            detail = (
                f"Detected {expected_rule_id}"
                if ok
                else f"Expected {expected_rule_id}, got {ids}"
            )
            results.append((case_id, ok, detail))

    # --- Positive controls (POS_01..POS_08) ---
    assert_pass("POS_01_FULL_V2_ALL_GATES", ["0", "1", "2", "3", "4", "5", "6"])
    assert_pass("POS_02_GATE_0_FOUNDATION", ["0"])
    assert_pass("POS_03_GATE_1_APISHIELD_WITH_DOC_COMMENTS", ["1"])
    assert_pass("POS_04_GATE_2_JWTSECURITYCORE", ["2"])
    assert_pass("POS_05_GATE_3_TOKENREVOCATION_FAILOPEN_BRANCH", ["3"])
    assert_pass("POS_06_GATE_4_RATELIMITING", ["4"])
    assert_pass("POS_07_GATE_5_RESILIENTHTTP", ["5"])
    with tempfile.TemporaryDirectory(prefix="oracle-POS_08-") as tmp:
        pdir = Path(tmp)
        build_synthetic_pack_artifacts(pdir, contract["packages"], contract["target_version"], contract["target_framework"])
        v: list[Violation] = []
        inspect_packed_artifacts(pdir, contract["packages"], contract["target_version"], contract["target_framework"], "6", v)
        results.append(("POS_08_NUPKG_ZIP_INSPECTION", len(v) == 0, "All 5 nupkg+snupkg+README+XML valid" if not v else str(v)))

    # --- Negative controls (NEG_01..NEG_21) ---
    def append_file(rel: str, snippet: str):
        def _mut(root: Path) -> None:
            p = root / rel
            p.write_text(p.read_text(encoding="utf-8") + "\n" + snippet + "\n", encoding="utf-8")
        return _mut

    def replace_in_file(rel: str, old: str, new: str):
        def _mut(root: Path) -> None:
            p = root / rel
            p.write_text(p.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
        return _mut

    assert_fail(
        "NEG_01_APISHIELD_BREACH_HTTPS",
        ["1"],
        "ASP-F01-BREACH-HTTPS-COMPRESSION",
        append_file("src/Cemsamy.AspNetCore.ApiShieldPack/ApiShieldPack.cs", "class Bad { void X(dynamic o) { o.EnableForHttps = true; } }"),
    )
    assert_fail(
        "NEG_02_APISHIELD_XSS_BLOCK",
        ["1"],
        "ASP-F02-DEPRECATED-XSS-BLOCK",
        append_file("src/Cemsamy.AspNetCore.ApiShieldPack/ApiShieldPack.cs", 'class Bad { string H = "1; mode=block"; }'),
    )
    assert_fail(
        "NEG_03_APISHIELD_PATH_TOLOWER",
        ["1"],
        "ASP-F03-PATH-TOLOWER-ALLOC",
        append_file("src/Cemsamy.AspNetCore.ApiShieldPack/ApiShieldPack.cs", "class Bad { string? X(HttpContext c) => c.Request.Path.Value?.ToLowerInvariant(); }"),
    )
    assert_fail(
        "NEG_04_APISHIELD_BRAND_URN",
        ["1"],
        "ASP-F05-HARDCODED-BRAND-URN",
        append_file("src/Cemsamy.AspNetCore.ApiShieldPack/ApiShieldPack.cs", 'class Bad { string T = "urn:cemsamy:api-shield-pack:validation-error"; }'),
    )
    assert_fail(
        "NEG_05_APISHIELD_MISSING_VALIDATE_ON_START",
        ["1"],
        "ASP-R03-VALIDATE-ON-START",
        replace_in_file("src/Cemsamy.AspNetCore.ApiShieldPack/ApiShieldPack.cs", ".ValidateOnStart()", ""),
    )
    assert_fail(
        "NEG_06_VERSION_1_0_0_MISMATCH",
        ["0"],
        "FND-PROP-Version",
        replace_in_file("Directory.Build.props", "<Version>2.0.0</Version>", "<Version>1.0.0</Version>"),
    )
    assert_fail(
        "NEG_07_CS1591_SUPPRESSION",
        ["0"],
        "FND-NO-CS1591",
        replace_in_file("Directory.Build.props", "</PropertyGroup>", "  <NoWarn>$(NoWarn);CS1591</NoWarn>\n  </PropertyGroup>"),
    )
    assert_fail(
        "NEG_08_JWT_VALIDATE_LIFETIME_FALSE",
        ["2"],
        "JWT-F04-DISABLED-VALIDATION",
        append_file("src/Cemsamy.AspNetCore.JwtSecurityCore/JwtSecurityCore.cs", "class Bad { bool X() { var p = new TokenValidationParameters { ValidateLifetime = false }; return p.ValidateLifetime; } }"),
    )
    assert_fail(
        "NEG_09_JWT_CHAR_LENGTH_KEY",
        ["2"],
        "JWT-F07-CHAR-LENGTH-KEY-CHECK",
        append_file("src/Cemsamy.AspNetCore.JwtSecurityCore/JwtSecurityCore.cs", "class Bad { bool X(JwtSecurityOptions o) => o.SecretKey.Length < 32; }"),
    )
    assert_fail(
        "NEG_10_TRK_WALL_CLOCK",
        ["3"],
        "TRK-F01-WALL-CLOCK",
        append_file("src/Cemsamy.AspNetCore.TokenRevocationKit/TokenRevocationKit.cs", "class Bad { DateTimeOffset Now() => DateTimeOffset.UtcNow; }"),
    )
    assert_fail(
        "NEG_11_TRK_SILENT_FAIL_OPEN",
        ["3"],
        "TRK-F03-UNCONDITIONAL-FAIL-OPEN",
        append_file("src/Cemsamy.AspNetCore.TokenRevocationKit/TokenRevocationKit.cs", 'class Bad { dynamic _logger; bool X() { try { return true; } catch (Exception ex) { _logger.LogWarning(ex, "fail"); return false; } } }'),
    )
    assert_fail(
        "NEG_12_RLP_RAW_IP_TOSTRING",
        ["4"],
        "RLP-F02-RAW-REMOTE-IP-TOSTRING",
        append_file("src/Cemsamy.AspNetCore.RateLimitingPolicyPack/RateLimitingPolicyPack.cs", "class Bad { string? X(HttpContext c) => c.Connection.RemoteIpAddress?.ToString(); }"),
    )
    assert_fail(
        "NEG_13_RLP_SPOOFABLE_XFF",
        ["4"],
        "RLP-F01-SPOOFABLE-HEADERS",
        append_file("src/Cemsamy.AspNetCore.RateLimitingPolicyPack/RateLimitingPolicyPack.cs", 'class Bad { string X(HttpContext c) => c.Request.Headers["X-Forwarded-For"].ToString(); }'),
    )
    assert_fail(
        "NEG_14_RHC_BARE_STANDARD_RESILIENCE",
        ["5"],
        "RHC-F01-BARE-STANDARD-RESILIENCE",
        append_file("src/Cemsamy.AspNetCore.ResilientHttpClientPack/ResilientHttpClientPack.cs", "class Bad { void X(IHttpClientBuilder b) { b.AddStandardResilienceHandler(); } }"),
    )
    assert_fail(
        "NEG_15_RHC_SHARED_COOKIES_TRUE",
        ["5"],
        "RHC-F03-SHARED-COOKIES-DEFAULT",
        append_file("src/Cemsamy.AspNetCore.ResilientHttpClientPack/ResilientHttpClientPack.cs", "class Bad { void X(SocketsHttpHandler h) { h.UseCookies = true; } }"),
    )
    assert_fail(
        "NEG_16_PUBLISH_MISSING_DOTNET_TEST",
        ["6"],
        "PUB-ORDER-MISSING",
        replace_in_file(".github/workflows/publish.yml", "      - run: dotnet test Cemsamy.AspNetCore.sln -c Release --no-build\n", ""),
    )
    assert_fail(
        "NEG_17_PUBLISH_TEST_AFTER_PUSH",
        ["6"],
        "PUB-ORDER-VIOLATION",
        lambda root: _write(
            root,
            ".github/workflows/publish.yml",
            "name: publish\njobs:\n  publish:\n    steps:\n      - run: dotnet build\n      - run: dotnet pack\n      - run: dotnet nuget push\n      - run: dotnet test\n",
        ),
    )
    assert_fail(
        "NEG_18_MISSING_CHANGELOG",
        ["6"],
        "REL-CHANGELOG-MISSING",
        lambda root: (root / "CHANGELOG.md").unlink(),
    )
    with tempfile.TemporaryDirectory(prefix="oracle-NEG_19-") as tmp:
        pdir = Path(tmp)
        build_synthetic_pack_artifacts(pdir, contract["packages"], contract["target_version"], contract["target_framework"], corrupt_xml=True)
        v = []
        inspect_packed_artifacts(pdir, contract["packages"], contract["target_version"], contract["target_framework"], "6", v)
        ids = [x.rule_id for x in v]
        ok = "PACK-XML-EMPTY" in ids
        results.append(("NEG_19_NUPKG_EMPTY_XML_DOC", ok, "Detected PACK-XML-EMPTY" if ok else f"Got {ids}"))

    assert_fail(
        "NEG_20_SKIPPED_XUNIT_TEST",
        ["1"],
        "GLOB-NO-SKIPPED-TESTS",
        append_file("tests/Cemsamy.AspNetCore.ApiShieldPack.Tests/SmokeTests.cs", 'class SkipBad { [Fact(Skip = "broken")] public void Bad() {} }'),
    )
    assert_fail(
        "NEG_21_TRK_PLAINTEXT_TOKEN_LOG_ARG",
        ["3"],
        "TRK-F09-PLAINTEXT-TOKEN-LOG",
        append_file("src/Cemsamy.AspNetCore.TokenRevocationKit/TokenRevocationKit.cs", 'class BadLog { dynamic _logger; void X(string token) { _logger.LogWarning("Bad {Token}", token); } }'),
    )

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"=== ORACLE SELF-TEST ({passed}/{total} PASS) ===")
    for cid, ok, detail in results:
        status = "PASS" if ok else "FAIL"
        print(f"  [{status}] {cid}: {detail}")

    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Cemsamy.AspNetCore v2.0.0 Production-Hardening Verification Oracle")
    parser.add_argument("--repo", type=Path, default=DEFAULT_REPO_ROOT, help="Repository root path")
    parser.add_argument("--contract", type=Path, default=DEFAULT_CONTRACT_PATH, help="Path to v2_hardening_contracts.json")
    parser.add_argument("--gate", action="append", choices=["0", "1", "2", "3", "4", "5", "6"], help="Specific gate(s) to verify")
    parser.add_argument("--all", action="store_true", help="Verify all gates 0..6")
    parser.add_argument("--with-tests", action="store_true", help="Also execute dotnet build/test (and pack+inspect on gate 6 / --all)")
    parser.add_argument("--baseline", action="store_true", help="Run baseline audit across all gates 0..6 and summarize per gate")
    parser.add_argument("--self-test", action="store_true", help="Run synthetic positive & negative oracle self-tests")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")

    args = parser.parse_args()
    contract = load_contract(args.contract)

    if args.self_test:
        return run_self_test(contract)

    start = time.monotonic()
    gates = args.gate if args.gate else ["0", "1", "2", "3", "4", "5", "6"]
    violations = run_static_gates(args.repo, contract, gates)

    if args.with_tests and not args.baseline:
        run_dotnet_checks(args.repo, contract, gates, violations)

    elapsed = time.monotonic() - start
    passed = len(violations) == 0

    if args.json:
        payload = {
            "status": "PASS" if passed else "FAIL",
            "mode": "baseline" if args.baseline else ("with-tests" if args.with_tests else "static"),
            "gates": gates,
            "elapsed_seconds": round(elapsed, 3),
            "violation_count": len(violations),
            "violations": [asdict(v) for v in violations],
        }
        print(json.dumps(payload, indent=2))
        return 0 if passed else 1

    header = "BASELINE AUDIT" if args.baseline else "ORACLE VERIFICATION"
    print(f"=== Cemsamy.AspNetCore v2.0.0 {header} ({'PASS' if passed else 'FAIL'}) ===")
    print(f"Gates: {', '.join(gates)} | Violations: {len(violations)} | Elapsed: {elapsed:.2f}s")

    if violations:
        by_gate: dict[str, list[Violation]] = {}
        for v in violations:
            by_gate.setdefault(v.gate, []).append(v)
        for g in gates:
            gv = by_gate.get(g, [])
            gname = contract["gates"].get(g, {}).get("name", f"Gate {g}")
            if not gv:
                print(f"\n[PASS] Gate {g} — {gname} (0 violations)")
                continue
            print(f"\n[FAIL] Gate {g} — {gname} ({len(gv)} violations)")
            for v in gv:
                loc = f"{v.path}:{v.line}" if v.line is not None else v.path
                print(f"  - [{v.rule_id}] {loc} -> {v.message}")
    else:
        for g in gates:
            gname = contract["gates"].get(g, {}).get("name", f"Gate {g}")
            print(f"  [PASS] Gate {g} — {gname}")

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
