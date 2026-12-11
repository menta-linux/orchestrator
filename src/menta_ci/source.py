"""Candidate source preparation (plan 4.3 step 2). Untrusted archive in, isolated workspace out; nothing is pushed."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from debian.changelog import Changelog

from .candidate import sha256_file
from .results import Result
from .targets import Target
from .version import candidate_version


class SourceError(Exception):
    pass


@dataclass
class PreparedSource:
    dsc: Path | None
    version: str
    source_package: str
    orig: Path
    srcdir: Path
    packaging_commit: str
    source_sha256: str
    patch_results: list[Result] = field(default_factory=list)


def packaging_commit(pkg_repo: Path) -> str:
    """Pinned commit of a packaging checkout; refuse a dirty tree (a pin must describe exactly what is built)."""
    head = subprocess.run(["git", "-C", str(pkg_repo), "rev-parse", "HEAD"], capture_output=True, text=True)
    if head.returncode:
        raise SourceError(f"{pkg_repo} is not a git checkout: {head.stderr.strip()}")
    dirty = subprocess.run(["git", "-C", str(pkg_repo), "status", "--porcelain", "--", "debian"], capture_output=True, text=True).stdout
    if dirty.strip():
        raise SourceError(f"{pkg_repo}/debian has uncommitted changes; candidate identity requires a pinned commit")
    return head.stdout.strip()


def commit_date(pkg_repo: Path, commit: str) -> str:
    """RFC 2822 committer date of the pinned commit: deterministic, and (normally) newer than the previous changelog entry."""
    p = subprocess.run(["git", "-C", str(pkg_repo), "show", "-s", "--format=%cD", commit], capture_output=True, text=True)
    if p.returncode:
        raise SourceError(f"cannot read commit date: {p.stderr.strip()}")
    return p.stdout.strip()


_MAGIC = ((b"\xfd7zXZ\x00", ".tar.xz"), (b"\x1f\x8b", ".tar.gz"), (b"BZh", ".tar.bz2"), (b"\x28\xb5\x2f\xfd", ".tar.zst"))


def archive_extension(path: Path) -> str:
    """Compression by magic bytes, not by file name (a watch quirk can hand us a file called 'v1.2.3')."""
    head = path.read_bytes()[:8]
    for magic, ext in _MAGIC:
        if head.startswith(magic):
            return ext
    raise SourceError(f"{path.name}: not a recognized compressed tar archive (xz, gzip, bzip2 or zstd)")


def safe_extract(tarball: Path, dest: Path) -> Path:
    """Extract with Python's 'data' filter: rejects absolute paths, '..', device nodes and escaping links."""
    dest.mkdir(parents=True)
    try:
        with tarfile.open(tarball) as tf:
            tf.extractall(dest, filter="data")
    except (tarfile.TarError, OSError) as e:
        raise SourceError(f"unsafe or corrupt archive {tarball.name}: {e}") from e
    tops = [p for p in dest.iterdir()]
    if len(tops) != 1 or not tops[0].is_dir():
        raise SourceError(f"archive must contain exactly one top-level directory, found {[p.name for p in tops]}")
    return tops[0]


def _series(patches: Path) -> list[tuple[str, str]]:
    f = patches / "series"
    if not f.exists():
        return []
    out = []
    for line in f.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            parts = line.split()
            out.append((parts[0], next((p for p in parts[1:] if p.startswith("-p")), "-p1")))
    return out


def check_patches(srcdir: Path, target: str, repro: str) -> list[Result]:
    """Apply each series patch in order on a scratch copy; report failed or already-applied (stale) patches.

    The real build still applies the series through the standard dpkg-source/quilt flow exactly once; this
    pass only produces actionable evidence and never rewrites a patch or skips one.
    """
    pdir = srcdir / "debian" / "patches"
    series = _series(pdir)
    if not series:
        return [Result("BLD-001", "NOT_APPLICABLE", target, "packaging carries no quilt patch series", {}, reproduction=repro)]
    out: list[Result] = []
    with tempfile.TemporaryDirectory(prefix="menta-patch-") as td:
        scratch = Path(td) / "s"
        shutil.copytree(srcdir, scratch, symlinks=True)
        for name, pflag in series:
            patch = scratch / "debian" / "patches" / name
            base = ["patch", pflag, "-F0", "--no-backup-if-mismatch", "-s", "-i", str(patch)]
            fwd = subprocess.run([*base, "--dry-run"], cwd=scratch, capture_output=True, text=True)
            if fwd.returncode == 0:
                subprocess.run(base, cwd=scratch, check=True, capture_output=True)
                out.append(Result("BLD-001", "PASS", target, f"{name}: applies cleanly", {"patch": name}, tool="patch", reproduction=repro))
                continue
            rev = subprocess.run([*base, "--dry-run", "-R"], cwd=scratch, capture_output=True, text=True)
            if rev.returncode == 0:
                out.append(Result("BLD-001", "FAIL", target, f"{name}: already applied by this upstream release (stale patch)",
                                  {"patch": name, "kind": "already-applied", "patch_output": (fwd.stdout + fwd.stderr)[-600:]},
                                  expected="every patch in debian/patches/series is still necessary for this upstream release",
                                  actual=f"{name} reverses cleanly: upstream already contains it; remove it from series",
                                  tool="patch", reproduction=repro))
            else:
                out.append(Result("BLD-001", "FAIL", target, f"{name}: does not apply to this upstream release",
                                  {"patch": name, "kind": "does-not-apply", "patch_output": (fwd.stdout + fwd.stderr)[-600:]},
                                  expected="patch applies to the exact upstream release",
                                  actual=(fwd.stdout + fwd.stderr).strip()[-300:], tool="patch", reproduction=repro))
    return out


def _changelog_entry(source: str, version: str, distribution: str, trailer_from: str) -> str:
    return (f"{source} ({version}) {distribution}; urgency=medium\n\n"
            f"  * Menta CI candidate build of upstream release (no packaging change).\n\n"
            f" -- Menta Linux <packages@menta-linux.invalid>  {trailer_from}\n\n")


def cap_debhelper_compat(control: Path, maximum: int) -> bool:
    """Lower `debhelper-compat (= N)` to what the target distribution has. Only ever applied to the prepared copy, never to the repository."""
    text = control.read_text()
    new = re.sub(r"(debhelper-compat\s*\(=\s*)(\d+)(\s*\))", lambda m: f"{m.group(1)}{min(int(m.group(2)), maximum)}{m.group(3)}", text)
    if new != text:
        control.write_text(new)
    return new != text


def prepare(pkg_repo: Path, tarball: Path, expected_sha256: str, upstream: str, target: Target, out: Path,
            accepted: tuple[str, ...] = (), all_suffixes: tuple[str, ...] = (), commit: str | None = None) -> PreparedSource:
    commit = commit or packaging_commit(pkg_repo)
    actual = sha256_file(tarball)
    if actual != expected_sha256:
        raise SourceError(f"source tarball sha256 mismatch (tampered or wrong asset): expected {expected_sha256}, got {actual}")
    out.mkdir(parents=True)
    pdeb = out / "packaging"
    pdeb.mkdir()
    ar = subprocess.run(["git", "-C", str(pkg_repo), "archive", commit, "debian"], capture_output=True)
    if ar.returncode:
        raise SourceError(f"git archive failed: {ar.stderr.decode()}")
    subprocess.run(["tar", "-x", "-C", str(pdeb)], input=ar.stdout, check=True)
    fmt = (pdeb / "debian/source/format").read_text().strip() if (pdeb / "debian/source/format").exists() else "1.0"
    if "native" in fmt:
        raise SourceError(f"source format '{fmt}' unsupported by the upstream-release flow")
    cl = Changelog((pdeb / "debian/changelog").read_text())
    source = cl.package
    version = candidate_version(str(cl.version), upstream, target.version_suffix, accepted, all_suffixes)

    ext = archive_extension(tarball)
    orig = out / f"{source}_{upstream}.orig{ext}"
    shutil.copyfile(tarball, orig)                                  # original bytes preserved (plan 6.3)
    top = safe_extract(orig, out / "x")
    srcdir = out / f"{source}-{upstream}"
    top.rename(srcdir)
    shutil.rmtree(srcdir / "debian", ignore_errors=True)
    shutil.copytree(pdeb / "debian", srcdir / "debian", symlinks=True)
    if target.max_debhelper_compat:
        cap_debhelper_compat(srcdir / "debian/control", target.max_debhelper_compat)
    clf = srcdir / "debian/changelog"
    old = clf.read_text()
    if str(cl.version).split(":")[-1].split("-")[0] == upstream.split(":")[-1] or version == str(cl.version):
        # the maintainer already wrote the entry for this upstream: build *that* entry for the target (version suffix and
        # distribution only) instead of stacking a second entry on top (duplicate/backwards versions)
        head, nl, rest = old.partition("\n")
        clf.write_text(re.sub(r"^(\S+) \([^)]*\) \S+;", lambda m: f"{m.group(1)} ({version}) {target.distribution};", head, count=1) + nl + rest)
    else:
        clf.write_text(_changelog_entry(source, version, target.distribution, commit_date(pkg_repo, commit)) + old)
    patches = check_patches(srcdir, target.name, f"menta-ci prepare --repo {pkg_repo.name} --upstream {upstream}")
    if any(r.status == "FAIL" for r in patches):          # actionable per-patch report first; dpkg-source would only say 'patch failed'
        return PreparedSource(None, version, source, orig, srcdir, commit, actual, patches)
    p = subprocess.run(["dpkg-source", "-b", srcdir.name], cwd=out, capture_output=True, text=True)
    if p.returncode:
        raise SourceError(f"dpkg-source -b failed: {p.stderr.strip()[-500:]}")
    dsc = next(out.glob(f"{source}_{version.split(':')[-1]}.dsc"))
    return PreparedSource(dsc, version, source, orig, srcdir, commit, actual, patches)


def worktree_snapshot(pkg_repo: Path, dest: Path) -> Path:
    """Scratch git repo holding the *current working tree* of debian/ (uncommitted maintainer edits), pinned at a deterministic commit.

    Lets the maintainer validate a change before committing; the real checkout is read, never modified. The commit date is the date
    of the top changelog entry, so the same working tree always yields the same commit id."""
    shutil.rmtree(dest, ignore_errors=True)                      # re-runnable: a snapshot is derived data
    dest.mkdir(parents=True)
    shutil.copytree(pkg_repo / "debian", dest / "debian", symlinks=True)
    date = Changelog((dest / "debian/changelog").read_text(), max_blocks=1).date
    env = {"GIT_AUTHOR_NAME": "Menta CI", "GIT_AUTHOR_EMAIL": "ci@invalid", "GIT_COMMITTER_NAME": "Menta CI", "GIT_COMMITTER_EMAIL": "ci@invalid",
           "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date, "PATH": os.environ["PATH"], "HOME": str(dest)}
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "snapshot of the working tree (not a real commit)"]):
        subprocess.run(["git", "-C", str(dest), *args], check=True, capture_output=True, env=env)
    return dest
