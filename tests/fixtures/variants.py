"""Packaging variants of the real pkg-mate-desktop debian/ used by the acceptance fixture (plan 5.3).

Package-specific names are allowed here (fixtures); the orchestrator runtime has none of them.
"""
from __future__ import annotations

import shutil
from pathlib import Path

PROTO_LINE = "usr/share/mate-wayland-protocols/"
SHARE_PC_LINE = "usr/share/pkgconfig/"


def _copy(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst, symlinks=True)
    return dst


def _drop_lines(path: Path, *lines: str) -> None:
    keep = [l for l in path.read_text().splitlines() if l.strip() not in lines]
    path.write_text("\n".join(keep) + "\n")


def current_menta(src: Path, dst: Path) -> Path:
    """The packaging exactly as it exists today (ships protocols inside libmate-desktop-dev)."""
    return _copy(src, dst)


def clean_unmodified(src: Path, dst: Path) -> Path:
    """Packaging that has never heard of the protocols and has no broad share/pkgconfig glob."""
    d = _copy(src, dst)
    _drop_lines(d / "libmate-desktop-dev.install", PROTO_LINE, SHARE_PC_LINE)
    return d


def broad_wildcard(src: Path, dst: Path) -> Path:
    """No explicit protocol line, but a broad glob swallows the .pc into the dev package."""
    d = _copy(src, dst)
    _drop_lines(d / "libmate-desktop-dev.install", PROTO_LINE)
    return d


def fixed_split(src: Path, dst: Path, pkg: str = "mate-wayland-protocols", pc_glob: str | None = None,
                data_dir: str = "usr/share/mate-wayland-protocols/") -> Path:
    """Maintainer's fix: architecture-independent binary package owning exactly the component."""
    d = _copy(src, dst)
    _drop_lines(d / "libmate-desktop-dev.install", PROTO_LINE, SHARE_PC_LINE)
    ctl = (d / "control").read_text()
    ctl = ctl.rstrip("\n") + f"""

Package: {pkg}
Section: libdevel
Architecture: all
Multi-Arch: foreign
Depends: ${{misc:Depends}}
Description: MATE Wayland protocol definitions
 Protocol XML files and pkg-config metadata, installed independently of
 libmate-desktop-dev so that other packages can consume them.
"""
    (d / "control").write_text(ctl)
    (d / f"{pkg}.install").write_text(f"{data_dir}\n{pc_glob or 'usr/share/pkgconfig/' + pkg + '.pc'}\n")
    return d


def fixed_split_with_transition(src: Path, dst: Path, old_owner: str = "libmate-desktop-dev", version: str = "1.29.3-1~") -> Path:
    """fixed_split plus the upgrade relations for files that used to live in the old owner."""
    d = fixed_split(src, dst)
    ctl = (d / "control").read_text()
    ctl = ctl.replace("Depends: ${misc:Depends}\nDescription: MATE Wayland protocol definitions",
                      f"Depends: ${{misc:Depends}}\nBreaks: {old_owner} (<< {version})\nReplaces: {old_owner} (<< {version})\n"
                      "Description: MATE Wayland protocol definitions")
    (d / "control").write_text(ctl)
    return d


def fixed_split_replaces_only(src: Path, dst: Path, old_owner: str = "libmate-desktop-dev", version: str = "1.29.3-1~") -> Path:
    d = fixed_split(src, dst)
    ctl = (d / "control").read_text()
    ctl = ctl.replace("Depends: ${misc:Depends}\nDescription: MATE Wayland protocol definitions",
                      f"Depends: ${{misc:Depends}}\nReplaces: {old_owner} (<< {version})\nDescription: MATE Wayland protocol definitions")
    (d / "control").write_text(ctl)
    return d


def make_git_repo(root: Path, name: str, variant, src_debian: Path, drop_patches: tuple[str, ...] = ()) -> Path:
    """Scratch git repo of a packaging variant, so a candidate can pin a real commit (the real pkg-* checkout is never touched)."""
    import subprocess
    repo = root / name
    tmp = root / f"{name}-tmp"
    d = variant(src_debian, tmp)
    shutil.copytree(d, repo / "debian", symlinks=True)
    shutil.rmtree(tmp)
    ser = repo / "debian/patches/series"
    ser.write_text("\n".join(l for l in ser.read_text().splitlines() if l.strip() not in drop_patches) + "\n")
    for p in drop_patches:
        (repo / "debian/patches" / p).unlink()
    g = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=Menta CI Test", "-c", "user.email=ci@invalid", *a], check=True, capture_output=True)
    g("init", "-q")
    g("add", "-A")
    g("commit", "-q", "-m", "fixture packaging")
    return repo
