"""PKG-001 / PKG-004 / PKG-006: pure policy over (inventory, ownership, control). No package names."""
from __future__ import annotations

from pathlib import Path

from ..debian import SourceControl
from ..detectors import elf, protocol
from ..ownership import Ownership
from ..results import Result

TOOL = "menta-ci ownership_rules; dh_install/dh_missing (debhelper); pkg-config"


def _arch_specific(path: str, staging: Path) -> bool:
    """Evidence a package carries architecture-specific/public-library payload."""
    if path.startswith("usr/include/") or "/pkgconfig/" in path and not path.startswith("usr/share/pkgconfig/"):
        return True
    if "/lib/" in path and (".so" in path.rsplit("/", 1)[-1]):
        return True
    f = staging / path
    return f.is_file() and not f.is_symlink() and elf.is_elf(f)


def pkg001_missing(own: Ownership, target: str, repro: str) -> Result:
    if own.missing:
        return Result("PKG-001", "FAIL", target, f"{len(own.missing)} installed file(s) are not assigned to any package",
                      {"unowned_files": own.missing, "dh_missing": own.dh_missing_output[-1500:]},
                      expected="every file in the upstream install tree is installed by a package or excluded in "
                               "debian/not-installed", actual=f"{len(own.missing)} file(s) unowned",
                      tool=TOOL, reproduction=repro)
    return Result("PKG-001", "PASS", target, "all installed files are owned (dh_missing --fail-missing clean)",
                  {}, tool=TOOL, reproduction=repro)


def pkg006_duplicates(own: Ownership, target: str, repro: str) -> Result:
    dups = {p: sorted(o) for p, o in own.owners.items() if len(o) > 1}
    # plain directories do not count; own.owners only holds non-directories
    if dups:
        return Result("PKG-006", "FAIL", target, f"{len(dups)} file(s) are owned by more than one package",
                      {"duplicates": dups}, expected="each non-directory path is owned by exactly one package",
                      actual=f"{len(dups)} duplicate(s)", tool=TOOL, reproduction=repro)
    return Result("PKG-006", "PASS", target, "no duplicate payload ownership", {}, tool=TOOL, reproduction=repro)


def pkg004_protocols(staging: Path, own: Ownership, ctl: SourceControl, target: str, repro: str) -> list[Result]:
    comps = protocol.detect(staging)
    if not comps:
        return [Result("PKG-004", "NOT_APPLICABLE", target,
                       "no protocol component detected in the installed tree (no pkg-config module in share/pkgconfig "
                       "exposing a directory of <protocol> XML files)", {}, tool=TOOL, reproduction=repro)]
    out: list[Result] = []
    for c in comps:
        owners = {p: sorted(own.owners.get(p, ())) for p in c.paths}
        evidence = {"module": c.module, "paths": list(c.paths), "owners": owners}
        if c.invalid_xml:
            out.append(Result("PKG-004", "FAIL", target, f"protocol module {c.module}: malformed protocol XML",
                              {**evidence, "malformed": list(c.invalid_xml)}, expected="all protocol XML files parse",
                              actual=f"malformed: {list(c.invalid_xml)}", tool=TOOL, reproduction=repro))
            continue
        unowned = [p for p, o in owners.items() if not o]
        pkgs = sorted({q for o in owners.values() for q in o})
        problems: list[str] = []
        if unowned:
            problems.append(f"no owning package for {unowned}")
        if len(pkgs) > 1:
            problems.append(f"component split across packages {pkgs}")
        for pk in pkgs:
            b = next((x for x in ctl.binaries if x.name == pk), None)
            if b is None:
                problems.append(f"owner {pk} is not a binary package in debian/control")
                continue
            if b.architecture != "all":
                problems.append(f"owner {pk} is Architecture: {b.architecture}, component data is architecture-independent")
            extra = [p for p in own.files_of(pk) if p not in c.paths and _arch_specific(p, staging)]
            if extra:
                problems.append(f"owner {pk} also ships public library/header payload (e.g. {extra[:3]}): "
                                f"component is not independently consumable")
        if problems:
            out.append(Result("PKG-004", "FAIL", target,
                              f"protocol module '{c.module}' lacks a policy-compliant independent binary package",
                              {**evidence, "problems": problems},
                              expected="component files owned by exactly one Architecture: all package that ships no "
                                       "library/header payload",
                              actual="; ".join(problems), tool=TOOL, reproduction=repro))
        else:
            out.append(Result("PKG-004", "PASS", target,
                              f"protocol module '{c.module}' is owned by independent package {pkgs[0]}",
                              evidence, tool=TOOL, reproduction=repro))
    return out
