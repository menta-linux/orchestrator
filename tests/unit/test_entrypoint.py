"""Regression: the workflows run `python -m menta_ci.cli ...`; every command must be reachable through that entry point."""
import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"


def run(*args):
    return subprocess.run([sys.executable, "-m", "menta_ci.cli", *args], env={**os.environ, "PYTHONPATH": str(SRC)}, capture_output=True, text=True)


def test_orchestration_commands_are_reachable_via_module_entry_point(tmp_path):
    # a command that reaches _orchestrate (defined late in the module) must fail on its arguments, never with a NameError
    p = run("reconcile", "--state", str(tmp_path / "none"), "--work", str(tmp_path / "w"), "--public-key", str(tmp_path / "missing.pem"))
    assert "NameError" not in p.stderr, p.stderr[-400:]
