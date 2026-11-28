"""Settings-migration harness (MIG-001): isolated D-Bus + dconf, never touches host settings.

A fixture (kept in the packaging repo: debian/menta-ci/migrations/*.json) describes:
  initial : {"/dconf/path": "<GVariant text>"}   state seeded before the migration command
  command : [argv...]                            the real program/script under test (run twice)
  expect  : {"/dconf/path": "<GVariant text>"}   state required after the first run
Idempotence is checked as: full dconf dump after run 2 == after run 1.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from .results import Result

TOOL = "dbus-run-session; dconf"


def _script(td: Path, fx: dict) -> str:
    seeds = "\n".join(f"dconf write {json.dumps(k)} {json.dumps(v)}" for k, v in fx.get("initial", {}).items())
    cmd = " ".join(json.dumps(c) for c in fx["command"])
    keys = "".join(f"echo '@@KEY {k}'; dconf read {json.dumps(k)}\n" for k in fx.get("expect", {}))
    return f"""set -e
{seeds}
{cmd}
echo '@@AFTER1'; dconf dump /
{keys}echo '@@END1'
{cmd}
echo '@@AFTER2'; dconf dump /
"""


def run_fixture(fixture: Path, schema_dir: Path | None, target: str) -> Result:
    fx = json.loads(fixture.read_text())
    with tempfile.TemporaryDirectory(prefix="menta-mig-") as td:
        home = Path(td) / "home"
        home.mkdir()
        env = {"PATH": os.environ["PATH"], "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
               "XDG_DATA_HOME": str(home / ".local/share"), "XDG_RUNTIME_DIR": str(Path(td) / "run"),
               "GSETTINGS_BACKEND": "dconf", "LC_ALL": "C"}
        (Path(td) / "run").mkdir(mode=0o700)
        if schema_dir:
            env["GSETTINGS_SCHEMA_DIR"] = str(schema_dir)
        p = subprocess.run(["dbus-run-session", "--", "bash", "-c", _script(Path(td), fx)], capture_output=True, text=True,
                           env=env, cwd=fixture.parent, timeout=120)
    repro = f"menta-ci migrate --fixture {fixture}"
    if p.returncode != 0:
        return Result("MIG-001", "FAIL", target, f"{fixture.name}: migration command failed", {"stderr": p.stderr[-800:]},
                      expected="migration exits 0 on first and repeated startup", actual=f"rc={p.returncode}: {p.stderr[-200:]}",
                      tool=TOOL, reproduction=repro)
    out = p.stdout
    a1 = out.split("@@AFTER1")[1].split("@@KEY")[0].split("@@END1")[0].strip()
    a2 = out.split("@@AFTER2")[1].strip()
    keys = {}
    for chunk in out.split("@@AFTER1")[1].split("@@END1")[0].split("@@KEY ")[1:]:
        name, _, val = chunk.partition("\n")
        keys[name.strip()] = val.strip()
    bad = {k: {"expected": v, "actual": keys.get(k)} for k, v in fx.get("expect", {}).items() if keys.get(k) != v}
    if bad:
        return Result("MIG-001", "FAIL", target, f"{fixture.name}: migrated settings differ from expectation", {"mismatch": bad},
                      expected=json.dumps(fx["expect"]), actual=json.dumps({k: keys.get(k) for k in fx["expect"]}),
                      tool=TOOL, reproduction=repro)
    if a1 != a2:
        return Result("MIG-001", "FAIL", target, f"{fixture.name}: migration is not idempotent", {"after_first": a1, "after_second": a2},
                      expected="state after second run equals state after first", actual="state changed on repeated startup",
                      tool=TOOL, reproduction=repro)
    return Result("MIG-001", "PASS", target, f"{fixture.name}: migrated as expected and idempotent", {}, tool=TOOL, reproduction=repro)
