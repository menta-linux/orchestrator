"""Upstream source acquisition through the package's own debian/watch (uscan does the mangling, signatures and git-mode tarballs)."""
from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path


class FetchError(Exception):
    pass


def fetch_source(pkg_repo: Path, version: str, dest: Path) -> tuple[Path, str]:
    """Download exactly `version`; returns (tarball, upstream url). The orchestrator hashes it: that digest is what gets authorized."""
    import re
    dest.mkdir(parents=True, exist_ok=True)
    p = subprocess.run(["uscan", "--dehs", "--download-version", version, "--destdir", str(dest), "--no-symlink"], cwd=pkg_repo,
                       capture_output=True, text=True, timeout=600)
    m = re.search(r"<dehs>.*?</dehs>", p.stdout, re.S)
    if not m:
        raise FetchError(f"uscan produced no report (rc={p.returncode}): {(p.stdout + p.stderr)[-300:]}")
    root = ET.fromstring(m.group(0))
    if root.find("errors") is not None:
        raise FetchError(" ".join((root.findtext("errors") or "").split())[:300])
    target = (root.findtext("target") or "").strip()
    f = dest / target
    if not target or not f.is_file():
        raise FetchError(f"uscan reported target {target!r} but no such file in {dest}")
    return f, (root.findtext("upstream-url") or "").strip()
