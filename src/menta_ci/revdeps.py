"""Reverse-dependency rebuilds against a candidate (plan 6.2 / 7): consumers must still build and install with the new packages."""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import repo_validation
from .graph import Graph, load_source
from .pipeline import CandidateRun, run_candidate
from .results import Result
from .source import worktree_snapshot
from .targets import DEFAULT_POLICY, Target
from .upstream import fetch_source
from .candidate import sha256_file

TOOL = "menta-ci revdeps (sbuild probe build with the candidate's packages as prerequisites)"


@dataclass
class ConsumerOutcome:
    repo: str
    source: str
    version: str
    state: str
    debs: list[Path] = field(default_factory=list)
    results: list[Result] = field(default_factory=list)


def direct_consumers(graph: Graph, source: str) -> list[str]:
    """Sources that build-depend on a binary of `source`, in dependency order (waves) — derived from Debian metadata only."""
    waves, _ = graph.schedule()
    wanted = {s for s, deps in graph.edges.items() if source in deps}
    return [s for w in waves for s in w if s in wanted]


def is_snapshot_version(v: str) -> bool:
    return "+git" in v or "~git" in v


def rebuild_consumers(consumers: list[str], graph: Graph, repos_dir: Path, new_debs: list[Path], prereq_debs: list[Path], target: Target, workdir: Path,
                      arch: str = "amd64", fetch: Callable = fetch_source, preflight: Callable = run_candidate, pool_dirs: tuple[Path, ...] = (),
                      snapshot_provider=None, policy_dir: Path = DEFAULT_POLICY) -> list[ConsumerOutcome]:
    outcomes: list[ConsumerOutcome] = []
    built_debs: list[Path] = []
    for src in consumers:
        node = graph.nodes[src]
        repo = repos_dir / node.repo
        upstream = node.version.split(":")[-1].rsplit("-", 1)[0]
        if is_snapshot_version(upstream):
            outcomes.append(ConsumerOutcome(node.repo, src, upstream, "REVIEW", results=[Result(
                "REV-001", "REVIEW", target.name, f"{src} {upstream} is packaged from a git snapshot: no release tarball to rebuild from",
                {"version": upstream}, expected="every direct consumer is rebuilt against the candidate",
                actual="source not reproducible from a release; needs orchestrator-hosted snapshot sources", tool=TOOL, reproduction=f"menta-ci revdeps {src}")]))
            continue
        w = workdir / src
        snap = worktree_snapshot(repo, w / "repo")
        try:
            tarball, _url = fetch(repo, upstream, w / "upstream")
        except Exception as e:                                           # noqa: BLE001
            outcomes.append(ConsumerOutcome(node.repo, src, upstream, "INFRA_ERROR", results=[Result(
                "REV-001", "INFRA_ERROR", target.name, f"{src}: cannot fetch source {upstream}", {"error": str(e)}, expected="source available", actual=str(e)[:200],
                tool=TOOL, reproduction=f"menta-ci revdeps {src}")]))
            continue
        pool = tuple([*new_debs, *prereq_debs, *built_debs])
        run = preflight(snap, tarball, sha256_file(tarball), upstream, target.name, w / "build", arch, production=False, pool_dirs=pool_dirs,
                        pool_debs=pool, snapshot_provider=snapshot_provider, policy_dir=policy_dir)
        debs = [d for d in (run.probe.used.debs if run.probe and run.probe.used else []) if "dbgsym" not in d.name]
        bad = [r for r in run.results if r.status in ("FAIL", "REVIEW", "INFRA_ERROR")]
        if run.state == "BUILT":
            built_debs += debs
            outcomes.append(ConsumerOutcome(node.repo, src, upstream, "BUILT", debs, [Result(
                "REV-001", "PASS", target.name, f"{src} {upstream} rebuilds against the candidate and passes the preflight gates ({len(debs)} binary package(s))",
                {"version": run.version}, tool=TOOL, reproduction=f"menta-ci revdeps {src}")]))
        else:
            first = bad[0] if bad else None
            outcomes.append(ConsumerOutcome(node.repo, src, upstream, run.state if run.state != "BUILT" else "FAIL", results=[Result(
                "REV-001", "FAIL" if run.state == "FAIL" else "REVIEW" if run.state in ("REVIEW", "BLOCKED_DEPENDENCY") else "INFRA_ERROR", target.name,
                f"{src} {upstream} does NOT rebuild against the candidate ({run.state})",
                {"findings": [{"rule": r.rule_id, "status": r.status, "summary": r.summary[:160], "actual": r.actual[:300]} for r in bad[:6]],
                 "attempts": [a.to_dict() for a in (run.probe.attempts if run.probe else [])]},
                expected="consumer builds with the candidate's development packages", actual=(first.summary if first else run.state), tool=TOOL,
                reproduction=f"menta-ci revdeps {src}")]))
    return outcomes
