"""Signed Debian archive metadata capture + build-dependency lock verification (plan 6.1 / 6.2).

Indices are fetched over HTTP, the InRelease signature is verified with gpgv against the Debian archive keyring,
and every Packages file is checked against the SHA256 listed in that signed Release. The digests form the
`environment` evidence of a candidate. Nothing here trusts a mirror's unsigned bytes.
"""
from __future__ import annotations

import hashlib
import re
import lzma
import gzip
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from debian.deb822 import Deb822, Packages

from .targets import Target

CACHE = Path.home() / ".cache" / "menta-ci" / "archive"


class ArchiveError(Exception):
    pass


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "menta-ci"}), timeout=60) as r:
        return r.read()


@dataclass
class SuiteSnapshot:
    suite: str
    inrelease_sha256: str
    date: str
    valid_until: str
    packages: dict[str, str]                                  # "main/binary-amd64/Packages.xz" -> sha256
    index: dict[tuple[str, str], set[str]] = field(default_factory=dict, repr=False)   # (name, arch) -> versions
    provides: dict[str, list[tuple[str, str, str]]] = field(default_factory=dict, repr=False)  # virtual -> (provider, ver, provided ver)
    meta: dict[str, tuple[str, bool, str]] = field(default_factory=dict, repr=False)           # name -> (priority, essential, source)

    def manifest(self) -> dict:
        return {"suite": self.suite, "inrelease_sha256": self.inrelease_sha256, "date": self.date,
                "valid_until": self.valid_until, "packages": self.packages}


def verify_inrelease(data: bytes, keyring: str) -> bytes:
    """Return the signed text; raise unless gpgv verifies it against the keyring."""
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "InRelease"
        f.write_bytes(data)
        out = Path(td) / "Release"
        p = subprocess.run(["gpgv", "--keyring", keyring, "--output", str(out), str(f)], capture_output=True, text=True)
        if p.returncode != 0:
            raise ArchiveError(f"InRelease signature verification failed: {p.stderr.strip()[-300:]}")
        return out.read_bytes()


def _decompress(name: str, data: bytes) -> bytes:
    return lzma.decompress(data) if name.endswith(".xz") else gzip.decompress(data) if name.endswith(".gz") else data


def fetch_suite(target: Target, suite: str, arch: str, with_index: bool = True, sleep=None) -> SuiteSnapshot:
    """One suite from a signed Release. A mirror that is syncing can serve an index that does not match the Release it just served: that is retried
    from the Release on (a few times, a little later) and is never treated as an answer."""
    import time
    pause = sleep or time.sleep
    for attempt, wait in enumerate((5, 20, 60, None)):
        try:
            return _fetch_suite_once(target, suite, arch, with_index)
        except ArchiveError as e:
            if "SHA256 differs" not in str(e) or wait is None:
                raise
            pause(wait)
    raise AssertionError("unreachable")


def _fetch_suite_once(target: Target, suite: str, arch: str, with_index: bool = True) -> SuiteSnapshot:
    base = f"{target.mirror_for(suite)}/dists/{suite}"
    raw = _get(f"{base}/InRelease")
    rel = Deb822(verify_inrelease(raw, target.keyring).decode())
    if rel.get("Suite", "") and rel["Codename"] != suite and rel["Suite"] != suite:
        raise ArchiveError(f"{suite}: Release says Suite={rel['Suite']} Codename={rel['Codename']}")
    listed = {l.split()[2]: (l.split()[0], int(l.split()[1])) for l in rel["SHA256"].strip().splitlines()}
    snap = SuiteSnapshot(suite, hashlib.sha256(raw).hexdigest(), rel.get("Date", ""), rel.get("Valid-Until", ""), {})
    if not with_index:
        return snap
    for comp in target.components:
        for a in (arch, "all"):
            for ext in (".xz", ".gz"):
                rel_path = f"{comp}/binary-{a}/Packages{ext}"
                if rel_path in listed:
                    break
            else:
                continue                                                    # suite has no such index (e.g. empty 'all')
            sha, _size = listed[rel_path]
            cache = CACHE / sha
            if cache.exists():
                blob = cache.read_bytes()
            else:
                blob = _get(f"{base}/{rel_path}")
                if hashlib.sha256(blob).hexdigest() != sha:
                    raise ArchiveError(f"{suite}/{rel_path}: SHA256 differs from the signed Release")
                CACHE.mkdir(parents=True, exist_ok=True)
                cache.write_bytes(blob)
            snap.packages[rel_path] = sha
            text = _decompress(rel_path, blob).decode(errors="replace")
            for para in Packages.iter_paragraphs(text, fields=["Package", "Version", "Architecture", "Provides", "Priority", "Essential", "Source"], use_apt_pkg=False):
                snap.meta.setdefault(para["Package"], (para.get("Priority", ""), para.get("Essential", "no") == "yes",
                                                       para.get("Source", para["Package"]).split()[0]))
                snap.index.setdefault((para["Package"], para["Architecture"]), set()).add(para["Version"])
                if para.get("Provides"):
                    for item in para["Provides"].split(","):
                        m = re.match(r"\s*([^\s(]+)(?:\s*\(=\s*([^)]+)\))?", item)
                        if m:
                            snap.provides.setdefault(m.group(1), []).append((para["Package"], para["Version"], m.group(2) or ""))
    return snap


@dataclass
class ArchiveSnapshot:
    target: str
    suites: dict[str, SuiteSnapshot]

    def manifest(self) -> dict:
        return {"target": self.target, "suites": [s.manifest() for _, s in sorted(self.suites.items())]}

    def digest(self) -> str:
        import json
        return hashlib.sha256(json.dumps(self.manifest(), sort_keys=True).encode()).hexdigest()

    def suites_providing(self, name: str, version: str) -> list[str]:
        return sorted(s for s, snap in self.suites.items()
                      if any(version in snap.index.get((name, a), ()) for a in ("amd64", "all", "arm64", "i386")))


def capture(target: Target, arch: str = "amd64", suites: tuple[str, ...] | None = None) -> ArchiveSnapshot:
    names = suites if suites is not None else target.permitted_suites
    bad = set(names) & set(target.forbidden_suites)
    if bad:
        raise ArchiveError(f"refusing to capture forbidden suites for {target.name}: {sorted(bad)}")
    return ArchiveSnapshot(target.name, {s: fetch_suite(target, s, arch) for s in names})


def parse_installed_build_depends(buildinfo: Path) -> list[tuple[str, str]]:
    with buildinfo.open() as f:
        d = Deb822(f)
    out = []
    for line in d.get("Installed-Build-Depends", "").replace("\n", " ").split(","):
        line = line.strip()
        if not line:
            continue
        name, _, rest = line.partition(" (= ")
        out.append((name.strip().split(":")[0], rest.rstrip(") ").strip()))
    return out


@dataclass
class LockReport:
    ok: bool
    total: int
    by_suite: dict[str, int]
    unknown: list[tuple[str, str]]          # installed but present in no permitted suite
    forbidden: list[tuple[str, str, list[str]]]
    backports: list[tuple[str, str]]        # installed from the backports suite (must be recorded)
    menta_pool: list[tuple[str, str]]


def verify_lock(buildinfo: Path, target: Target, *snapshots: ArchiveSnapshot, menta_pool: set[str] | dict[str, set[str]] | None = None,
                forbidden: ArchiveSnapshot | None = None) -> LockReport:
    """Every installed build dependency must exist, at the exact version, in a permitted suite of the target.

    Several snapshots (before/after the build) are accepted so that an archive push during the build is not
    mistaken for contamination. `forbidden` (optional) lets us name the Sid-like suite a package leaked from.
    """
    deps = parse_installed_build_depends(buildinfo)
    by_suite: dict[str, int] = {}
    unknown, leaked, bpo, pool = [], [], [], []
    for name, ver in deps:
        if menta_pool and name in menta_pool:
            if not isinstance(menta_pool, dict) or ver in menta_pool[name]:
                pool.append((name, ver))
                continue
            # not one of Menta's provided builds: it is still fine if a permitted Debian suite carries exactly this version (a higher Debian
            # version of a same-named package wins over Menta's); anything else is contamination, checked below
        found = sorted({s for snap in snapshots for s in snap.suites_providing(name, ver)})
        if not found:
            hit = forbidden.suites_providing(name, ver) if forbidden else []
            (leaked if hit else unknown).append((name, ver, hit) if hit else (name, ver))
            continue
        # prefer the most specific permitted suite for accounting
        main = [s for s in found if s != target.backports_suite]
        chosen = main[0] if main else found[0]
        by_suite[chosen] = by_suite.get(chosen, 0) + 1
        if not main and target.backports_suite in found:
            bpo.append((name, ver))
    return LockReport(not unknown and not leaked, len(deps), by_suite, unknown, leaked, bpo, pool)
