"""Rootless throw-away Debian chroots (one user+mount+pid namespace; subuid mapping; no sudo, no host mounts left behind)."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

CACHE = Path.home() / ".cache" / "menta-ci" / "chroot"
DRIVER = r"""set -euo pipefail
R="$1"; BASE="$2"; STAGE="$3"
mkdir -p "$R" && tar -C "$R" -xf "$BASE"
cp -a "$STAGE" "$R/stage"
mount -t proc proc "$R/proc"
mount --rbind /dev "$R/dev"
rm -f "$R/etc/resolv.conf"; cp /etc/resolv.conf "$R/etc/resolv.conf"
exec chroot "$R" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive bash /stage/steps.sh
"""
NS = ["unshare", "--map-auto", "--map-root-user", "--mount", "--pid", "--fork", "--mount-proc"]


class ChrootError(Exception):
    pass


def base_tarball(suite: str, mirror: str = "http://deb.debian.org/debian", variant: str = "minbase") -> Path:
    """Cached minimal base without /dev nodes (device nodes cannot be created in a user namespace; /dev is bind-mounted instead)."""
    CACHE.mkdir(parents=True, exist_ok=True)
    out = CACHE / f"{suite}-{variant}.tar.gz"
    if not out.exists():
        tmp = CACHE / f"{suite}-{variant}.part.tar.gz"
        p = subprocess.run(["mmdebstrap", f"--variant={variant}", "--mode=unshare", "--skip=output/dev", suite, str(tmp), mirror],
                           capture_output=True, text=True)
        if p.returncode:
            raise ChrootError(f"mmdebstrap failed: {p.stderr[-400:]}")
        tmp.rename(out)
    return out


@dataclass
class ChrootRun:
    rc: int
    output: str
    data: dict[str, list[str]] = field(default_factory=dict)       # "@@KEY rest" lines grouped by KEY
    sections: dict[str, str] = field(default_factory=dict)         # text between "@@BEGIN name" and "@@END name"

    def phase_rc(self, name: str) -> int | None:
        for line in self.data.get("RC", []):
            n, _, rc = line.rpartition(" ")
            if n == name:
                return int(rc)
        return None


def parse(output: str) -> tuple[dict[str, list[str]], dict[str, str]]:
    data: dict[str, list[str]] = {}
    sections: dict[str, str] = {}
    cur, buf = None, []
    for line in output.splitlines():
        if line.startswith("@@BEGIN "):
            cur, buf = line[8:].strip(), []
        elif line.startswith("@@END ") and cur:
            sections[cur] = "\n".join(buf)
            cur = None
        elif cur is not None:
            buf.append(line)
        elif line.startswith("@@"):
            k, _, rest = line[2:].partition(" ")
            data.setdefault(k, []).append(rest)
    return data, sections


def run(base: Path, steps: str, files: dict[str, Path], workdir: Path, timeout: int = 3600) -> ChrootRun:
    """Run `steps` (a bash script) as root inside a fresh chroot of `base`. `files` maps stage-relative names to host files."""
    if workdir.exists():
        cleanup(workdir)
    stage = workdir / "stage"
    stage.mkdir(parents=True)
    (stage / "steps.sh").write_text("set -u\n" + steps)
    (workdir / "driver.sh").write_text(DRIVER)
    for rel, src in files.items():
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    env = {**os.environ, "PATH": "/usr/sbin:/sbin:" + os.environ["PATH"]}
    try:
        p = subprocess.run([*NS, "bash", str(workdir / "driver.sh"), str(workdir / "root"), str(base), str(stage)], capture_output=True, text=True,
                           timeout=timeout, env=env)
    finally:
        cleanup(workdir / "root")
    data, sections = parse(p.stdout)
    return ChrootRun(p.returncode, p.stdout + ("\n[stderr]\n" + p.stderr if p.stderr.strip() else ""), data, sections)


def cleanup(path: Path) -> None:
    """Remove a tree whose files are owned by subordinate uids: only the mapped namespace may delete it."""
    if path.exists():
        subprocess.run([*NS[:3], "rm", "-rf", str(path)], capture_output=True)
        shutil.rmtree(path, ignore_errors=True)
