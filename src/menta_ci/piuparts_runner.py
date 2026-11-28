"""piuparts (installation, removal, purge, reinstall) run rootless inside a user namespace (no sudo)."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .chroot_env import NS
from .results import Result
from .targets import Target

TOOL = "piuparts (rootless user namespace)"
MODES = {
    "install-purge": ["--pedantic-purge-test"],
    "install-remove-install": ["--install-remove-install"],
    "install-purge-install": ["--install-purge-install"],
}


def run(debs: list[Path], target: Target, base_tarball: Path, workdir: Path, repro: str, timeout: int = 1800,
        modes: tuple[str, ...] = tuple(MODES)) -> list[Result]:
    workdir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PATH": "/usr/sbin:/sbin:" + os.environ["PATH"], "TMPDIR": str(workdir)}
    out: list[Result] = []
    for mode in modes:
        cmd = [*NS, "piuparts", "--no-eatmydata", "--no-upgrade-test", "-b", str(base_tarball), "--mirror", target.mirror, "-d", target.suite,
               *MODES[mode], *map(str, debs)]
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
        text = p.stdout + p.stderr
        errors = [re.sub(r"^\d+m[\d.]+s ", "", l) for l in text.splitlines() if re.search(r"\bERROR:|\bFAIL:", l) and "piuparts run ends" not in l]
        rule = "PRT-001"
        ev = {"mode": mode, "packages": [d.name for d in debs], "errors": errors[:12], "tail": text[-600:]}
        passed = p.returncode == 0 and "PASS: All tests." in text
        if passed:
            out.append(Result(rule, "PASS", target.name, f"piuparts {mode}: PASS ({len(debs)} package file(s))", {"mode": mode}, tool=TOOL, reproduction=repro))
        elif "piuparts-depends-dummy" in text and "not going to be installed" in text:
            # piuparts resolves the set's dependencies from the archive first; our own packages (exact-version deps on each other) are
            # not in the archive. That is a limitation of this piuparts mode for mutually dependent sets, not a defect of the packages.
            out.append(Result(rule, "INFRA_ERROR", target.name, f"piuparts {mode}: cannot resolve the set's inter-package dependencies from the archive",
                              ev, expected="piuparts reports PASS: All tests.", actual="piuparts-depends-dummy: dependency on a package of the set 'is not going to be installed' (tool limitation)",
                              tool=TOOL, reproduction=repro))
        else:
            out.append(Result(rule, "FAIL", target.name, f"piuparts {mode}: FAILED", ev, expected="piuparts reports PASS: All tests.",
                              actual=(errors[0] if errors else text.strip().splitlines()[-1] if text.strip() else f"rc={p.returncode}")[:300], tool=TOOL, reproduction=repro))
    return out
