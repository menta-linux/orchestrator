"""Upstream source acquisition through the package's own debian/watch (uscan does the mangling, signatures and git-mode tarballs)."""
from __future__ import annotations

import lzma
import re
import shutil
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


class FetchError(Exception):
    pass


COMPLETED: set[str] = set()          # tarballs this process completed with subprojects: their bytes are ours, not only upstream's


def fetch_source(pkg_repo: Path, version: str, dest: Path) -> tuple[Path, str]:
    """Download exactly `version`; returns (tarball, upstream url). The orchestrator hashes it: that digest is what gets authorized."""
    dest.mkdir(parents=True, exist_ok=True)
    from . import upstream_watch
    try:
        with tempfile.TemporaryDirectory() as td:
            tree = upstream_watch.fetch_tree(pkg_repo, Path(td)) or pkg_repo
            p = subprocess.run(["uscan", "--dehs", "--download-version", version, "--destdir", str(dest), "--no-symlink"], cwd=tree,
                               capture_output=True, text=True, timeout=600)
    except (upstream_watch.WatchError, OSError) as e:
        raise FetchError(f"cannot derive the upstream watch: {str(e)[:250]}") from e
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
    return vendor_subprojects(f), (root.findtext("upstream-url") or "").strip()


def _used_wraps(top: Path) -> list[str]:
    """Wraps the project builds unconditionally by name (`subproject('x')`) whose sources are not in the tree. A wrap that is only a
    fallback for a system library is left alone: the build uses the Debian package."""
    used: set[str] = set()
    for mb in top.rglob("meson.build"):
        if "subprojects" not in mb.relative_to(top).parts:
            used.update(re.findall(r"(?<![\w.])subproject\(\s*'([^']+)'", mb.read_text(errors="replace")))
    out = []
    for name in sorted(used):
        wrap = top / "subprojects" / f"{name}.wrap"
        if wrap.is_file():
            m = re.search(r"^directory\s*=\s*(\S+)", wrap.read_text(errors="replace"), re.M)
            if not (top / "subprojects" / (m.group(1) if m else name)).is_dir():
                out.append(name)
    return out


def vendor_subprojects(tarball: Path) -> Path:
    """A git snapshot lacks the meson subprojects a release tarball bundles, and Debian builds may not download. Fetch the missing ones with
    meson (which applies the project's own patches) and repack deterministically. A tarball that is already complete is returned as is."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        try:
            with tarfile.open(tarball) as tf:
                tf.extractall(root, filter="tar")
        except (tarfile.TarError, OSError, lzma.LZMAError) as e:
            raise FetchError(f"cannot unpack {tarball.name}: {str(e)[:200]}") from e
        tops = list(root.iterdir())
        if len(tops) != 1 or not (tops[0] / "meson.build").is_file():
            return tarball
        top = tops[0]
        missing = _used_wraps(top)
        if not missing:
            return tarball
        p = subprocess.run(["meson", "subprojects", "download", *missing], cwd=top, capture_output=True, text=True, timeout=900)
        still = _used_wraps(top)
        if p.returncode or still:
            raise FetchError(f"could not fetch the meson subproject(s) {still or missing}: {(p.stdout + p.stderr)[-300:]}")
        for vcs in (top / "subprojects").rglob(".git"):
            shutil.rmtree(vcs) if vcs.is_dir() else vcs.unlink()
        shutil.rmtree(top / "subprojects" / "packagecache", ignore_errors=True)

        def normal(ti: tarfile.TarInfo) -> tarfile.TarInfo:
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.mtime = 0
            return ti
        out = root / "vendored.tar.xz"
        with tarfile.open(out, "w:xz") as tf:                      # tarfile adds directory entries in sorted order
            tf.add(top, arcname=top.name, filter=normal)
        shutil.move(str(out), str(tarball.with_name(tarball.name.split(".tar.")[0] + ".tar.xz")))
    final = tarball.with_name(tarball.name.split(".tar.")[0] + ".tar.xz")
    if final != tarball:
        tarball.unlink(missing_ok=True)
    COMPLETED.add(str(final))
    return final
