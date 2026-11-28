"""Debian metadata via python-debian / dpkg (never regexes for control syntax)."""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from debian.deb822 import Deb822, PkgRelation


@dataclass(frozen=True)
class BinaryPackage:
    name: str
    architecture: str
    section: str
    multi_arch: str
    depends: str
    replaces: str = ""
    breaks: str = ""
    conflicts: str = ""


@dataclass(frozen=True)
class SourceControl:
    source: str
    binaries: tuple[BinaryPackage, ...]

    def binary(self, name: str) -> BinaryPackage:
        return next(b for b in self.binaries if b.name == name)


def parse_control(debian_dir: Path) -> SourceControl:
    with (debian_dir / "control").open() as f:
        paras = list(Deb822.iter_paragraphs(f))
    if not paras or "Source" not in paras[0]:
        raise ValueError(f"{debian_dir}/control has no Source paragraph")
    bins = tuple(
        BinaryPackage(p["Package"], p.get("Architecture", ""), p.get("Section", paras[0].get("Section", "")),
                      p.get("Multi-Arch", ""), p.get("Depends", ""),
                      p.get("Replaces", ""), p.get("Breaks", ""), p.get("Conflicts", ""))
        for p in paras[1:] if "Package" in p
    )
    return SourceControl(paras[0]["Source"], bins)


def compare_versions(a: str, op: str, b: str) -> bool:
    """dpkg --compare-versions; never lexical."""
    return subprocess.run(["dpkg", "--compare-versions", a, op, b]).returncode == 0


_SUBST_VERSION = re.compile(r"\(\s*[<>=]+\s*\$\{[^}]*\}\s*\)")
_SUBST = re.compile(r"\$\{[^}]*\}")


def _clean(field: str) -> str:
    """Drop substvars (and constraints made only of substvars), then empty list items."""
    f = _SUBST.sub("", _SUBST_VERSION.sub("", field))
    return ", ".join(x.strip() for x in f.replace("\n", " ").split(",") if x.strip())


def relations(field: str) -> list[list[dict]]:
    cleaned = _clean(field)
    return PkgRelation.parse_relations(cleaned) if cleaned else []


def relation_names(field: str) -> set[str]:
    """Package names in a relationship field; alternatives are flattened."""
    return {r["name"] for alts in relations(field) for r in alts}


def applies_to_arch(arch_field: str, arch: str) -> bool:
    """Whether a binary's Architecture field matches the host arch (dpkg-architecture, not string tricks)."""
    for a in arch_field.split():
        if a == "all" or subprocess.run(["dpkg-architecture", f"--host-arch={arch}", f"--is={a}"]).returncode == 0:
            return True
    return False
