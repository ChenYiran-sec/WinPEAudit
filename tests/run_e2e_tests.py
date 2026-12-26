#!/usr/bin/env python3
"""
End-to-end automated verification harness for WinPEAudit.
Runs 4 controlled, 100% harmless test scenarios against a built binary directory
and asserts both true-positive detection and clean-baseline zero false positives.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run_audit(winpeaudit_exe: Path, args: list[str], json_out: Path) -> dict:
    cmd = [str(winpeaudit_exe), *args, "--json", str(json_out)]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(
            f"winpeaudit failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(json_out.read_text(encoding="utf-8"))


def spawn_fixture(exe_path: Path) -> tuple[subprocess.Popen, str]:
    proc = subprocess.Popen(
        [str(exe_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(exe_path.parent),
    )
    ready_line = proc.stdout.readline().strip()
    if not ready_line.startswith("READY "):
        err = proc.stderr.read()
        proc.kill()
        raise RuntimeError(f"Fixture {exe_path.name} did not report READY: line={ready_line!r}, stderr={err!r}")
    return proc, ready_line


def stop_fixture(proc: subprocess.Popen) -> None:
    try:
        if proc.stdin:
            proc.stdin.write("\n")
            proc.stdin.flush()
            proc.stdin.close()
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
        proc.wait(timeout=5)


def rule_ids(report: dict) -> set[str]:
    return {f["rule_id"] for f in report.get("findings", [])}


def test_case_1_static_pe(bin_dir: Path, tmp_dir: Path) -> None:
    winpeaudit = bin_dir / "winpeaudit.exe"
    target = bin_dir / "fixture_static_pe.exe"
    report = run_audit(winpeaudit, ["pe", str(target)], tmp_dir / "case1_static.json")
    rules = rule_ids(report)

    required = {"PE-SEC-WX", "PE-SEC-ANOMALY", "PE-HIGH-ENTROPY", "PE-TLS-CALLBACK"}
    missing = required - rules
    if missing:
        raise AssertionError(f"Case 1 missing rules: {sorted(missing)}; got={sorted(rules)}")
    print(f"[PASS] Case 1 (Static PE Audit)          : detected {sorted(rules)}")


def test_case_2_clean_baseline(bin_dir: Path, tmp_dir: Path) -> None:
    winpeaudit = bin_dir / "winpeaudit.exe"
    fixture = bin_dir / "fixture_clean.exe"
    proc, ready = spawn_fixture(fixture)
    try:
        report = run_audit(winpeaudit, ["proc", str(proc.pid), "--check-hooks"], tmp_dir / "case2_clean.json")
    finally:
        stop_fixture(proc)

    alert_findings = [
        f for f in report.get("findings", [])
        if f.get("severity") in ("HIGH", "MEDIUM")
    ]
    if alert_findings:
        raise AssertionError(
            f"Case 2 expected 0 HIGH/MEDIUM findings on clean baseline, got {len(alert_findings)}: "
            f"{json.dumps(alert_findings, indent=2, ensure_ascii=False)}"
        )
    print(
        f"[PASS] Case 2 (Clean Process Baseline)   : HIGH=0, MEDIUM=0, info={len(report['findings'])}, "
        f"iat_checked={report['metadata'].get('iat_slots_checked')}, "
        f"prologues_checked={report['metadata'].get('prologues_checked')} ({ready})"
    )


def test_case_3_manual_map(bin_dir: Path, tmp_dir: Path) -> None:
    winpeaudit = bin_dir / "winpeaudit.exe"
    fixture = bin_dir / "fixture_manual_map.exe"
    proc, ready = spawn_fixture(fixture)
    try:
        report = run_audit(winpeaudit, ["proc", str(proc.pid)], tmp_dir / "case3_manual_map.json")
    finally:
        stop_fixture(proc)

    rules = rule_ids(report)
    required = {"MEM-UNBACKED-EXEC", "MEM-PROT-DRIFT", "MEM-PE-HEADER"}
    missing = required - rules
    if missing:
        raise AssertionError(f"Case 3 missing rules: {sorted(missing)}; got={sorted(rules)}")

    pe_findings = [f for f in report["findings"] if f["rule_id"] == "MEM-PE-HEADER"]
    export_names = [f.get("evidence", {}).get("export_dll_name", "") for f in pe_findings]
    if not any("calc_plugin" in name.lower() for name in export_names):
        raise AssertionError(f"Case 3 MEM-PE-HEADER did not identify calc_plugin.dll; exports={export_names}")

    print(f"[PASS] Case 3 (Manual PE Map Forensics)  : detected {sorted(rules)} (export={export_names})")


def test_case_4_hooks(bin_dir: Path, tmp_dir: Path) -> None:
    winpeaudit = bin_dir / "winpeaudit.exe"
    fixture = bin_dir / "fixture_hook_host.exe"
    proc, ready = spawn_fixture(fixture)
    try:
        report = run_audit(winpeaudit, ["proc", str(proc.pid), "--check-hooks"], tmp_dir / "case4_hooks.json")
    finally:
        stop_fixture(proc)

    rules = rule_ids(report)
    required = {"HOOK-IAT-REDIRECT", "HOOK-INLINE-PROLOGUE"}
    missing = required - rules
    if missing:
        raise AssertionError(
            f"Case 4 missing rules: {sorted(missing)}; got={sorted(rules)}\n"
            f"Findings:\n{json.dumps(report['findings'], indent=2, ensure_ascii=False)}"
        )

    iat_hits = [f for f in report["findings"] if f["rule_id"] == "HOOK-IAT-REDIRECT"]
    inline_hits = [f for f in report["findings"] if f["rule_id"] == "HOOK-INLINE-PROLOGUE"]
    if len(iat_hits) != 1 or not any("PluginCompute" in f["location"] for f in iat_hits):
        raise AssertionError(f"Case 4 expected exactly 1 IAT hit on PluginCompute: {iat_hits}")
    if len(inline_hits) != 1 or not any("PluginHelper" in f["location"] for f in inline_hits):
        raise AssertionError(f"Case 4 expected exactly 1 Inline hit on PluginHelper: {inline_hits}")

    print(
        f"[PASS] Case 4 (IAT + Inline Hook Audit)  : IAT hits={len(iat_hits)} (PluginCompute), "
        f"Inline hits={len(inline_hits)} (PluginHelper)"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run WinPEAudit E2E verification tests.")
    parser.add_argument("--bin-dir", required=True, help="Directory containing built winpeaudit.exe and fixtures")
    args = parser.parse_args()

    bin_dir = Path(args.bin_dir).resolve()
    if not (bin_dir / "winpeaudit.exe").exists():
        print(f"[FAIL] winpeaudit.exe not found in {bin_dir}", file=sys.stderr)
        return 1

    print(f"=== Running WinPEAudit E2E Suite against: {bin_dir} ===")
    with tempfile.TemporaryDirectory(prefix="winpeaudit_e2e_") as td:
        tmp_dir = Path(td)
        tests = [
            test_case_1_static_pe,
            test_case_2_clean_baseline,
            test_case_3_manual_map,
            test_case_4_hooks,
        ]
        for fn in tests:
            fn(bin_dir, tmp_dir)

    print("=== ALL 4 E2E SCENARIOS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
