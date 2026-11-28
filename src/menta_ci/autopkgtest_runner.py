"""Run autopkgtest (rootless `unshare` backend) on the built binaries: package-local debian/tests plus the central generic smoke test."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from .results import Result
from .targets import DEFAULT_POLICY, Target

TOOL = "autopkgtest (unshare backend)"
CENTRAL = "central-smoke"


def prepare_source_tree(dsc: Path, workdir: Path, policy_dir: Path = DEFAULT_POLICY) -> Path:
    """Unpacked source whose debian/tests = the package's own tests + the central smoke test. Never modifies the packaging repository."""
    src = workdir / "src"
    if src.exists():
        shutil.rmtree(src)
    subprocess.run(["dpkg-source", "-x", "--no-check", str(dsc), str(src)], check=True, capture_output=True)
    tests = src / "debian" / "tests"
    tests.mkdir(parents=True, exist_ok=True)
    control = tests / "control"
    existing = control.read_text() if control.exists() else ""
    shutil.copy2(policy_dir / "autopkgtest" / CENTRAL, tests / CENTRAL)
    (tests / CENTRAL).chmod(0o755)
    control.write_text(existing.rstrip("\n") + ("\n\n" if existing.strip() else "") +
                       f"Tests: {CENTRAL}\nDepends: @, pkgconf, python3\nRestrictions: needs-root, allow-stderr\n")
    return src


def run(debs: list[Path], dsc: Path, target: Target, base_tarball: Path, workdir: Path, repro: str, policy_dir: Path = DEFAULT_POLICY,
        timeout: int = 1800) -> list[Result]:
    workdir.mkdir(parents=True, exist_ok=True)
    src = prepare_source_tree(dsc, workdir, policy_dir)
    out = workdir / "out"
    if out.exists():
        shutil.rmtree(out)
    cmd = ["autopkgtest", "--output-dir", str(out), *map(str, debs), str(src), "--", "unshare", "-t", str(base_tarball), "-m", target.mirror,
           "-r", target.suite]
    env = {**os.environ, "PATH": "/usr/sbin:/sbin:" + os.environ["PATH"]}
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
    summary = (out / "summary").read_text() if (out / "summary").exists() else ""
    log = p.stdout + p.stderr
    smoke_log = (out / f"{CENTRAL}-stdout").read_text() if (out / f"{CENTRAL}-stdout").exists() else ""
    tests = {}
    for line in summary.splitlines():
        m = re.match(r"^(\S+)\s+(PASS|FAIL|FLAKY|SKIP)\b(.*)$", line)
        if m:
            tests[m.group(1)] = (m.group(2), m.group(3).strip())
    t = target.name
    ev = {"summary": summary, "smoke_output": smoke_log[-2500:], "exit_code": p.returncode}
    if not tests:
        return [Result("TST-001", "INFRA_ERROR", t, "autopkgtest produced no test summary", {**ev, "log_tail": log[-800:]},
                       expected="autopkgtest runs the tests and writes a summary", actual=f"rc={p.returncode}: {log[-200:]}", tool=TOOL, reproduction=repro)]
    out_res = []
    for name, (status, detail) in sorted(tests.items()):
        rule = "TST-001" if name == CENTRAL else "TST-002"
        label = "central smoke test" if name == CENTRAL else f"package test '{name}'"
        if status == "PASS":
            out_res.append(Result(rule, "PASS", t, f"{label}: PASS", ev if name == CENTRAL else {}, tool=TOOL, reproduction=repro))
        elif status == "FLAKY":
            out_res.append(Result(rule, "REVIEW", t, f"{label}: FLAKY (passing once on retry does not erase the evidence)", ev,
                                  expected="deterministic pass", actual="flaky", tool=TOOL, reproduction=repro))
        elif status == "SKIP":
            out_res.append(Result(rule, "REVIEW", t, f"{label}: skipped ({detail})", ev, expected="test runs", actual=detail or "skipped", tool=TOOL, reproduction=repro))
        else:
            out_res.append(Result(rule, "FAIL", t, f"{label}: FAIL", ev, expected="test passes on the installed packages",
                                  actual="; ".join(l for l in smoke_log.splitlines() if "FAIL" in l)[:300] or detail or "failed", tool=TOOL, reproduction=repro))
    return out_res
