"""Source/binary dependency graph from Debian metadata (plan 6.2). Parsing by python-debian; arch/profile
restrictions evaluated explicitly; scheduling by graphlib; solvability by dose (see dose.py), never by string matching."""
from __future__ import annotations

import graphlib
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from debian.changelog import Changelog
from debian.deb822 import Deb822
from debian.debian_support import Version

from .debian import _clean, relations


@dataclass
class SourceNode:
    source: str
    repo: str
    version: str
    binaries: dict[str, dict] = field(default_factory=dict)      # name -> {"arch", "provides": set, "depends": str}
    build_depends: dict[str, str] = field(default_factory=dict)  # field name -> raw value
    stanza: Deb822 | None = None

    @property
    def provided(self) -> set[str]:
        out = set(self.binaries)
        for b in self.binaries.values():
            out |= b["provides"]
        return out


def load_source(debian_dir: Path, repo: str = "") -> SourceNode:
    with (debian_dir / "control").open() as f:
        paras = list(Deb822.iter_paragraphs(f))
    src = paras[0]
    version = str(Changelog((debian_dir / "changelog").read_text(), max_blocks=1).version)
    node = SourceNode(src["Source"], repo or debian_dir.parent.name, version, stanza=src)
    for fld in ("Build-Depends", "Build-Depends-Indep", "Build-Depends-Arch", "Build-Conflicts", "Build-Conflicts-Indep", "Build-Conflicts-Arch"):
        if fld in src:
            node.build_depends[fld] = src[fld]
    for p in paras[1:]:
        if "Package" in p:
            prov = {r["name"] for alts in relations(p.get("Provides", "")) for r in alts}
            node.binaries[p["Package"]] = {"arch": p.get("Architecture", ""), "provides": prov, "depends": p.get("Depends", ""),
                                           "stanza": p}
    return node


def _arch_matches(restrictions, arch: str) -> bool:
    if not restrictions:
        return True
    pos = [r for r in restrictions if r.enabled]
    neg = [r for r in restrictions if not r.enabled]

    def is_(a: str) -> bool:
        return subprocess.run(["dpkg-architecture", f"--host-arch={arch}", f"--is={a}"]).returncode == 0

    if neg and any(is_(r.arch) for r in neg):
        return False
    return (not pos) or any(is_(r.arch) for r in pos)


def _profile_matches(restr, profiles: frozenset[str]) -> bool:
    if not restr:
        return True
    return any(all((t.profile in profiles) == t.enabled for t in group) for group in restr)


def build_requirements(node: SourceNode, arch: str, profiles: frozenset[str] = frozenset()) -> list[list[dict]]:
    """Applicable build-dependency alternatives (arch and profile restrictions evaluated)."""
    out = []
    for fld in ("Build-Depends", "Build-Depends-Indep", "Build-Depends-Arch"):
        for alts in relations(node.build_depends.get(fld, "")):
            kept = [a for a in alts if _arch_matches(a.get("arch"), arch) and _profile_matches(a.get("restrictions"), profiles)]
            if kept:
                out.append(kept)
    return out


@dataclass
class Graph:
    nodes: dict[str, SourceNode]
    edges: dict[str, set[str]]                  # source -> sources it needs built first
    external: dict[str, set[str]]               # source -> dependency names provided by nobody enrolled
    ambiguous: dict[str, dict[str, list[str]]]  # source -> dep name -> several enrolled providers

    def schedule(self) -> tuple[list[list[str]], list[list[str]]]:
        """(waves of sources buildable in parallel, cycles). Cyclic members are held, never weakened."""
        ts = graphlib.TopologicalSorter({s: set(d) for s, d in self.edges.items()})
        try:
            ts.prepare()
        except graphlib.CycleError as e:
            cyc = [list(e.args[1])]
            cyc_nodes = set(e.args[1])
            rest = {s: d - cyc_nodes for s, d in self.edges.items() if s not in cyc_nodes}
            ts2 = graphlib.TopologicalSorter(rest)
            ts2.prepare()
            return _waves(ts2), cyc
        return _waves(ts), []


def _waves(ts) -> list[list[str]]:
    waves = []
    while ts.is_active():
        ready = sorted(ts.get_ready())
        waves.append(ready)
        ts.done(*ready)
    return waves


def build_graph(nodes: list[SourceNode], arch: str, profiles: frozenset[str] = frozenset()) -> Graph:
    by = {n.source: n for n in nodes}
    prov: dict[str, list[str]] = {}
    for n in nodes:
        for name in n.provided:
            prov.setdefault(name, []).append(n.source)
    edges = {n.source: set() for n in nodes}
    external = {n.source: set() for n in nodes}
    ambiguous: dict[str, dict[str, list[str]]] = {}
    for n in nodes:
        for alts in build_requirements(n, arch, profiles):
            first = alts[0]["name"]                                       # sbuild's apt resolver uses the first alternative
            owners = [s for s in prov.get(first, []) if s != n.source]
            if len(owners) == 1:
                edges[n.source].add(owners[0])
            elif len(owners) > 1:
                ambiguous.setdefault(n.source, {})[first] = sorted(owners)
            elif n.source in prov.get(first, []):
                pass                                                      # satisfied by its own binaries (not a real build dep)
            else:
                external[n.source].add(first)
    return Graph(by, edges, external, ambiguous)
