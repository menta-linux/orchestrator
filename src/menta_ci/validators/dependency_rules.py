"""DEP-001..005: dependency provenance and Backports boundaries (plan 6.1). Generic: no package names, no central allow-list.

Backports are acceptable only as the *minimal, unambiguous, non-core* set a build/runtime actually needs, with every direct and
transitive package attributed to a signed suite. Anything beyond that is a maintainer REVIEW; package-local restrictions
(debian/menta-ci.toml [dependencies]) can forbid or approve specific names without touching the orchestrator.
"""
from __future__ import annotations

import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from debian.deb822 import Deb822

from .. import dose
from ..archive import ArchiveSnapshot, LockReport, parse_installed_build_depends
from ..debian import relation_names
from ..graph import SourceNode, build_requirements
from ..menta_toml import PackageConfig
from ..results import Result
from ..targets import DEFAULT_POLICY, Target

TOOL = "menta-ci dependency_rules; dose-builddebcheck; dose-debcheck"
IndexFactory = Callable[[set[str] | None], list[Path]]      # allowed backports names (None = whole suite) -> Packages files


def load_policy(policy_dir: Path = DEFAULT_POLICY) -> dict:
    return tomllib.loads((policy_dir / "backports.toml").read_text())


# ---------------------------------------------------------------- DEP-001 provenance
def provenance(buildinfo: Path, target: Target, snap: ArchiveSnapshot, node: SourceNode | None, arch: str,
               menta_pool: set[str] | None = None) -> list[dict]:
    """Every installed build dependency with its suite and whether the build asked for it (direct) or it came with one (transitive)."""
    direct: set[str] = set()
    if node is not None:
        for alts in build_requirements(node, arch):
            direct.add(alts[0]["name"])
    virtual_providers = {prov for v in direct for (prov, _ver, _pv) in snap.suites[target.suite].provides.get(v, [])} \
        if target.suite in snap.suites else set()
    for sn in snap.suites.values():
        for v in direct:
            virtual_providers |= {prov for (prov, _ver, _pv) in sn.provides.get(v, [])}
    out = []
    for name, ver in parse_installed_build_depends(buildinfo):
        suites = snap.suites_providing(name, ver)
        src = ""
        for s in suites:
            if name in snap.suites[s].meta:
                src = snap.suites[s].meta[name][2]
                break
        origin = "menta-pool" if (menta_pool and name in menta_pool) else (suites[0] if suites else "UNKNOWN")
        out.append({"package": name, "version": ver, "suite": origin if len(suites) < 2 else "+".join(suites),
                    "role": "direct" if (name in direct or name in virtual_providers) else "transitive", "source": src})
    return out


def dep001(prov: list[dict], target: Target, repro: str) -> Result:
    unknown = [p for p in prov if p["suite"] == "UNKNOWN"]
    by_role = {r: sum(1 for p in prov if p["role"] == r) for r in ("direct", "transitive")}
    ev = {"packages": prov, "counts": by_role}
    if unknown:
        return Result("DEP-001", "FAIL", target.name, f"{len(unknown)} installed build dependencies have no provenance in a permitted suite",
                      {**ev, "unknown": [(p["package"], p["version"]) for p in unknown]},
                      expected="every direct and transitive dependency attributed to a permitted, signed suite",
                      actual=f"unknown: {[p['package'] for p in unknown][:10]}", tool=TOOL, reproduction=repro)
    return Result("DEP-001", "PASS", target.name, f"complete provenance for {len(prov)} build dependencies "
                  f"({by_role['direct']} direct, {by_role['transitive']} transitive)", ev, tool=TOOL, reproduction=repro)


# ---------------------------------------------------------------- DEP-002 core protection
def dep002_core(backported: list[tuple[str, str]], stable: ArchiveSnapshot, target: Target, policy: dict, repro: str) -> Result:
    prot = set(policy["protected_priorities"])
    hits = []
    for name, ver in backported:
        for suite in target.archive_suites + target.security_suites:
            if suite in stable.suites and name in stable.suites[suite].meta:
                prio, essential, _src = stable.suites[suite].meta[name]
                if essential or prio in prot:
                    hits.append({"package": name, "backport_version": ver, "stable_priority": prio, "essential": essential, "suite": suite})
                break
    if hits:
        return Result("DEP-002", "FAIL", target.name, f"{len(hits)} core Stable component(s) would be replaced from backports",
                      {"replaced": hits}, expected="backports never replace Essential or required/important Stable packages",
                      actual="; ".join(f"{h['package']} ({'Essential' if h['essential'] else h['stable_priority']})" for h in hits),
                      tool=TOOL, reproduction=repro)
    return Result("DEP-002", "PASS", target.name, f"none of the {len(backported)} backported packages replaces a core Stable component",
                  {"checked": [n for n, _ in backported]}, tool=TOOL, reproduction=repro)


# ---------------------------------------------------------------- DEP-003 minimality / ambiguity / invasiveness
def _greedy(installed: list[str], solvable: Callable[[set[str]], bool]) -> set[str]:
    keep = set(installed)
    for n in installed:
        if solvable(keep - {n}):
            keep.discard(n)
    return keep


def dep003_minimal(installed: list[str], solvable: Callable[[set[str]], bool], approved: frozenset[str], upgraded: list[str],
                   new: list[str], policy: dict, cfg: PackageConfig, target: Target, repro: str) -> Result:
    ev = {"installed_backports": sorted(installed), "upgraded_stable_packages": sorted(upgraded), "new_packages": sorted(new)}
    if not installed:
        return Result("DEP-003", "NOT_APPLICABLE", target.name, "build used no packages from backports (nothing to minimise)", ev, tool=TOOL, reproduction=repro)
    if not solvable(set(installed)):
        return Result("DEP-003", "REVIEW", target.name, "cannot model the backports selection: build dependencies are not solvable with the installed set",
                      ev, expected="dose reproduces a solution from the packages the build actually installed",
                      actual="dose finds the installed set insufficient (the model of in-batch Menta binaries may be incomplete)",
                      tool=TOOL, reproduction=repro)
    fwd = _greedy(sorted(installed), solvable)
    rev = _greedy(sorted(installed, reverse=True), solvable)
    ev.update(minimal_forward=sorted(fwd), minimal_reverse=sorted(rev))
    if fwd != rev:
        return Result("DEP-003", "REVIEW", target.name, "ambiguous backports resolution: more than one minimal set satisfies the build dependencies", ev,
                      expected="a unique minimal set of backported packages", actual=f"{sorted(fwd)} vs {sorted(rev)}",
                      tool=TOOL, reproduction=repro)
    extras = sorted(set(installed) - fwd - approved)
    problems = []
    if extras:
        problems.append(f"{len(extras)} backported package(s) are not necessary to satisfy the build dependencies: {extras[:8]}")
    max_up = cfg.max_backports if cfg.max_backports is not None else policy["max_upgraded_packages"]
    if len([u for u in upgraded if u not in approved]) > max_up:
        problems.append(f"{len(upgraded)} existing Stable packages upgraded from backports (limit {max_up})")
    if len([n for n in new if n not in approved]) > policy["max_new_packages"]:
        problems.append(f"{len(new)} new packages from backports (limit {policy['max_new_packages']})")
    if problems:
        return Result("DEP-003", "REVIEW", target.name, "backports selection is larger than necessary or excessively invasive",
                      {**ev, "unnecessary": extras}, expected="minimal set within the invasiveness limits, or package-local approval",
                      actual="; ".join(problems), tool=TOOL, reproduction=repro)
    return Result("DEP-003", "PASS", target.name, f"backports selection is minimal and unambiguous ({len(fwd)} package(s))", ev,
                  tool=TOOL, reproduction=repro)


def make_solvable(nodes: list[SourceNode], pool: list[SourceNode], make_index: IndexFactory, source: str, arch: str):
    def solvable(allowed: set[str]) -> bool:
        res = dose.builddebcheck([*nodes, *pool], make_index(allowed), arch, checkonly=[source])
        return res.get(source, dose.SolveResult("broken")).status == "ok"
    return solvable


# ---------------------------------------------------------------- DEP-005 package-local restrictions
def dep005_local(backported: list[str], cfg: PackageConfig, target: Target, repro: str) -> list[Result]:
    out = []
    forbidden = sorted(set(backported) & cfg.forbid_backports)
    if forbidden:
        out.append(Result("DEP-005", "FAIL", target.name, f"packaging forbids backports for: {forbidden}", {"forbidden": forbidden},
                          expected="no package listed in debian/menta-ci.toml [dependencies] forbid_backports comes from backports",
                          actual=f"{forbidden} were installed from backports", tool=TOOL, reproduction=repro))
    approved = sorted(set(backported) & cfg.approved_backports)
    if approved:
        out.append(Result("DEP-005", "INFO", target.name, f"{len(approved)} backported package(s) explicitly approved by the packaging maintainer",
                          {"approved": approved}, tool=TOOL, reproduction=repro))
    if not out:
        out.append(Result("DEP-005", "PASS" if cfg != PackageConfig() else "NOT_APPLICABLE", target.name,
                          "no package-local dependency restriction violated" if cfg != PackageConfig() else
                          "packaging declares no package-local dependency restrictions", {}, tool=TOOL, reproduction=repro))
    return out


# ---------------------------------------------------------------- DEP-004 runtime installability
def deb_stanzas(debs: list[Path]) -> tuple[str, list[str]]:
    keep = ("Package", "Version", "Architecture", "Depends", "Pre-Depends", "Provides", "Conflicts", "Breaks", "Multi-Arch", "Source")
    texts, names = [], []
    for d in debs:
        c = Deb822(subprocess.run(["dpkg-deb", "-f", str(d)], capture_output=True, text=True, check=True).stdout)
        s = Deb822()
        for k in keep:
            if k in c:
                s[k] = c[k]
        texts.append(s.dump())
        names.append(c["Package"])
    return "\n".join(texts), names


def dep004_runtime(debs: list[Path], make_index: IndexFactory, pool_text: str, candidate_backports: list[str], target: Target,
                   arch: str, repro: str) -> Result:
    text, names = deb_stanzas(debs)
    stable = dose.debcheck(make_index(set()), text, pool_text, arch)
    bad = {n: r for n, r in stable.items() if r.status != "ok"}
    if not bad:
        return Result("DEP-004", "PASS", target.name, f"all {len(names)} binary packages are installable from the Stable-only archive",
                      {"packages": sorted(names), "runtime_backports": []}, tool=TOOL, reproduction=repro)
    unsat = sorted({u for r in bad.values() for u in r.unsatisfied})
    allowed = set(candidate_backports)
    res = dose.debcheck(make_index(allowed), text, pool_text, arch)
    if any(r.status != "ok" for r in res.values()):
        full = dose.debcheck(make_index(None), text, pool_text, arch)
        still = {n: r.unsatisfied for n, r in full.items() if r.status != "ok"}
        if still:
            return Result("DEP-004", "FAIL", target.name, f"{len(still)} binary package(s) are not installable even with backports",
                          {"uninstallable": still}, expected="every produced binary package is installable on the target from permitted suites",
                          actual="; ".join(f"{n}: {u[:2]}" for n, u in list(still.items())[:3]), tool=TOOL, reproduction=repro)
        return Result("DEP-004", "REVIEW", target.name, "installable only with backports beyond the build-time set; minimal runtime set not computed",
                      {"unsatisfied_in_stable": unsat}, expected="runtime backports are a subset of the build-time backports",
                      actual="needs additional backports", tool=TOOL, reproduction=repro)
    ok_worlds = lambda keep: all(r.status == "ok" for r in dose.debcheck(make_index(keep), text, pool_text, arch).values())
    minimal = _greedy(sorted(allowed), ok_worlds)
    return Result("DEP-004", "INFO", target.name, f"installable on the target; {len(minimal)} runtime backport(s) required: clients need the backports suite",
                  {"packages": sorted(names), "runtime_backports": sorted(minimal), "unsatisfied_in_stable": unsat},
                  tool=TOOL, reproduction=repro)


# ---------------------------------------------------------------- shared evaluation (pipeline preflight and reconcile final gate)
@dataclass
class DepContext:
    buildinfo: Path
    target: Target
    snapshot: ArchiveSnapshot
    node: SourceNode
    pool: list
    cfg: PackageConfig
    arch: str
    repro: str
    policy_dir: Path = DEFAULT_POLICY
    menta_pool: set = field(default_factory=set)
    menta_index: str = ""                    # Menta's published Packages index: part of the world the solver reasons about

    def __post_init__(self):
        self._tmp = Path(tempfile.mkdtemp(prefix="menta-idx-"))
        self._n = 0

    def make_index(self, allowed):
        self._n += 1
        d = self._tmp / str(self._n)
        d.mkdir()
        t = self.target
        files = dose.write_index(self.snapshot, d, t.permitted_suites,
                                 only=None if allowed is None or not t.backports_suite else {t.backports_suite: allowed})
        if self.menta_index:
            (d / "menta_published_Packages").write_text(self.menta_index)
            files.append(d / "menta_published_Packages")
        return files


def evaluate_build(ctx: DepContext, lock: LockReport) -> list[Result]:
    """DEP-001 always; DEP-002/003 when anything came from backports; DEP-005 package-local rules."""
    t = ctx.target
    pool_names = {b for n in ctx.pool for b in n.binaries} | set(ctx.menta_pool)
    prov = provenance(ctx.buildinfo, t, ctx.snapshot, ctx.node, ctx.arch, pool_names)
    out = [dep001(prov, t, ctx.repro)]
    names = sorted({n for n, _ in lock.backports})
    if t.backports_suite and lock.backports:
        policy = load_policy(ctx.policy_dir)
        stable = {n for s in t.archive_suites + t.security_suites for (n, _a) in ctx.snapshot.suites[s].index}
        out.append(dep002_core(lock.backports, ctx.snapshot, t, policy, ctx.repro))
        out.append(dep003_minimal(names, make_solvable([ctx.node], ctx.pool, ctx.make_index, ctx.node.source, ctx.arch), ctx.cfg.approved_backports,
                                  [n for n in names if n in stable], [n for n in names if n not in stable], policy, ctx.cfg, t, ctx.repro))
    out += dep005_local(names, ctx.cfg, t, ctx.repro)
    return out


def runtime_check(ctx: DepContext, debs: list[Path], lock: LockReport) -> Result:
    names = sorted({n for n, _ in lock.backports})
    return dep004_runtime(debs, ctx.make_index, dose.in_batch_packages_text(ctx.pool, ctx.arch), names, ctx.target, ctx.arch, ctx.repro)
