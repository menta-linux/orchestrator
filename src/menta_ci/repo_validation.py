"""Whole-set validation (plan 6.2 / 7): do the new and rebuilt binaries work *together* on the target? REPO-001..003."""
from __future__ import annotations

import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

from . import dose
from .archive import ArchiveSnapshot
from .debian import relation_names
from .results import Result
from .targets import Target
from .validators.dependency_rules import deb_stanzas

TOOL = "menta-ci repo_validation; dose-debcheck; dpkg-deb"


def _control(deb: Path) -> dict:
    from debian.deb822 import Deb822
    return dict(Deb822(subprocess.run(["dpkg-deb", "-f", str(deb)], capture_output=True, text=True, check=True).stdout))


def _paths(deb: Path) -> set[str]:
    out = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
    return {l.split(None, 5)[-1].split(" -> ")[0].removeprefix("./") for l in out.splitlines() if l[0] in "-lh"}


def validate_set(debs: list[Path], target: Target, snapshot: ArchiveSnapshot, repro: str, arch: str = "amd64",
                 with_backports: set[str] | None = None, index_files: list[Path] | None = None) -> list[Result]:
    t = target.name
    ctl = {d: _control(d) for d in debs}
    out: list[Result] = []
    # REPO-002: one (Package, Version, Architecture) is one set of bytes
    by_id: dict[tuple, list[Path]] = defaultdict(list)
    for d, c in ctl.items():
        by_id[(c["Package"], c["Version"], c["Architecture"])].append(d)
    dups = {k: [p.name for p in v] for k, v in by_id.items() if len(v) > 1}
    out.append(Result("REPO-002", "FAIL", t, f"{len(dups)} package identities appear more than once in the set", {"duplicates": {str(k): v for k, v in dups.items()}},
                      expected="each (Package, Version, Architecture) occurs once", actual=str(next(iter(dups))), tool=TOOL, reproduction=repro)
               if dups else Result("REPO-002", "PASS", t, f"{len(ctl)} distinct package identities", {}, tool=TOOL, reproduction=repro))
    # REPO-003: a file shipped by two packages needs a declared relationship, otherwise dpkg would refuse to co-install them
    owners: dict[str, set[str]] = defaultdict(set)
    for d in debs:
        for p in _paths(d):
            if not p.endswith("/"):
                owners[p].add(ctl[d]["Package"])
    rel = {c["Package"]: relation_names(c.get("Replaces", "")) | relation_names(c.get("Conflicts", "")) | relation_names(c.get("Breaks", "")) for c in ctl.values()}
    conflicts = []
    for p, pk in owners.items():
        if len(pk) > 1:
            names = sorted(pk)
            if not all(any(b in rel.get(a, ()) or a in rel.get(b, ()) for b in names if b != a) for a in names):
                conflicts.append((p, names))
    out.append(Result("REPO-003", "FAIL", t, f"{len(conflicts)} file(s) are shipped by several packages with no Replaces/Conflicts/Breaks between them",
                      {"files": conflicts[:15]}, expected="co-installable packages never share a path without a declared relationship",
                      actual=f"{conflicts[0][0]} in {conflicts[0][1]}", tool=TOOL, reproduction=repro)
               if conflicts else Result("REPO-003", "PASS", t, f"no undeclared file sharing across {len(owners)} paths", {}, tool=TOOL, reproduction=repro))
    # REPO-001: every package of the set is installable together, on the target, from its permitted suites
    fg, names = deb_stanzas(list(debs))
    suites = tuple(s for s in target.permitted_suites if s != target.backports_suite)
    with tempfile.TemporaryDirectory(prefix="menta-repo-") as td:
        files = index_files if index_files is not None else dose.write_index(snapshot, Path(td), suites + ((target.backports_suite,) if with_backports and target.backports_suite else ()),
                                 only={target.backports_suite: with_backports} if with_backports and target.backports_suite else None)
        res = dose.debcheck(files, fg, "", arch)
    bad = {n: r.unsatisfied[:3] for n, r in res.items() if r.status != "ok"}
    out.append(Result("REPO-001", "FAIL", t, f"{len(bad)} package(s) are not installable with the rest of the set on {t}", {"uninstallable": bad},
                      expected="every binary of the set installable from the target's permitted suites plus the set itself",
                      actual="; ".join(f"{n}: {u[:1]}" for n, u in list(bad.items())[:3]), tool=TOOL, reproduction=repro)
               if bad else Result("REPO-001", "PASS", t, f"all {len(res)} binary packages of the set are installable together on {t}", {"checked": len(res)}, tool=TOOL, reproduction=repro))
    return out
