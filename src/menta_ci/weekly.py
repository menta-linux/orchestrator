"""The central weekly run (plan 4.3): discover -> decide -> preflight -> authorize -> dispatch -> reconcile.

Nothing here is package-specific. Repositories are enumerated and enrolled from their own metadata; a new valid pkg-* repository is
picked up without a code change. Each candidate is isolated: one failure never stops an unrelated package.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import archive, authorization as au, discovery, menta_toml
from .debian import compare_versions
from .candidate import candidate_id, content_digest, policy_digest, sha256_file
from .dispatch import DispatchRefused, dispatch
from .final_gate import default_final_gate
from .graph import build_graph, load_source
from .pipeline import CandidateRun, run_candidate
from .plan import Upstream, resolve_upstream
from .reconcile import reconcile_all
from .source import SourceError, packaging_commit
from . import upstream as upstream_fetch
from .store import RULES_REVISION, Store
from .targets import DEFAULT_POLICY, Target, load_targets
from .build import resolve_chain
from .transport import Transport, TransportError
from .upstream import FetchError, fetch_source


@dataclass
class WeeklyConfig:
    repos_dir: Path
    state_dir: Path
    work_dir: Path
    public_key: Path
    targets: list[str]
    private_key: Path | None = None
    transport: Transport | None = None
    arch: str = "amd64"
    org: str = "menta-linux"
    dispatch_enabled: bool = False                        # dry-run by default: nothing is authorized-and-sent until explicitly enabled
    only: list[str] | None = None
    include_current: bool = False                         # bootstrap: also build each package's current upstream version
    policy_dir: Path = DEFAULT_POLICY
    clock: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc)
    resolve_upstream: Callable[[Path], Upstream] = resolve_upstream
    fetch_source: Callable[[Path, str, Path], tuple[Path, str]] = fetch_source
    preflight: Callable[..., CandidateRun] = run_candidate
    final_gate: Callable | None = None
    snapshot_provider: Callable[[Target], archive.ArchiveSnapshot] | None = None
    checkout: Callable[[discovery.Repo], Path] | None = None
    workflow: str = "build.yml"
    ref: str = ""                                          # "" = each repository's own default branch
    publish_authorization: Callable[[dict], str] | None = None    # makes the signed record fetchable by the worker (MENTA_CI_AUTH_BASE_URL)
    mirror: Callable[[Path, str], str] | None = None      # (tarball, sha256) -> URL the worker downloads exactly these bytes from



def authorized_version(version: str, native, used) -> str:
    """The version string follows the environment the build actually used: a fallback to backports changes the suffix (`~deb13` -> `~deb13+bpo`)."""
    if used.name != native.name and native.version_suffix and version.endswith(native.version_suffix):
        return version[: -len(native.version_suffix)] + used.version_suffix
    return version


@dataclass
class Report:
    started: str
    not_enrolled: dict = field(default_factory=dict)
    entries: list[dict] = field(default_factory=list)
    reconciled: dict = field(default_factory=dict)

    def add(self, **kw) -> dict:
        self.entries.append(kw)
        return kw

    def to_dict(self) -> dict:
        return {"started": self.started, "not_enrolled": self.not_enrolled, "entries": self.entries, "reconciled": self.reconciled}


def _snapshot_cache(cfg: WeeklyConfig):
    cache: dict[str, archive.ArchiveSnapshot] = {}
    provider = cfg.snapshot_provider or (lambda t: archive.capture(t, cfg.arch))

    def get(t: Target) -> archive.ArchiveSnapshot:
        if t.name not in cache:                           # one snapshot per target per run: the environment digest is stable inside a run
            cache[t.name] = provider(t)
        return cache[t.name]
    return get


def _versions_to_build(cfg: WeeklyConfig, store: Store, node, up: Upstream, target: str) -> list[tuple[str, str]]:
    """[(upstream version, reason)]: newer upstream; a retry of a held version (new commit changes the key); or bootstrap."""
    out: list[tuple[str, str]] = []
    if up.state == "newer":
        out.append((up.latest, "newer upstream release"))
    current = node.version.split(":")[-1].rsplit("-", 1)[0]
    held = {r["candidate"]["upstream_version"] for r in store.all() if r["candidate"]["source_package"] == node.source
            and r["candidate"]["target"] == target and r["state"] in ("FAIL", "REVIEW", "INFRA_ERROR", "BLOCKED_DEPENDENCY")}
    for v in sorted(held):
        if up.latest and compare_versions(up.latest, "gt", v):
            continue                       # superseded: upstream (or a changed release policy) has moved past this held version; retrying it is pointless
        if v not in [x[0] for x in out]:
            out.append((v, "re-validate a held version (packaging may have changed)"))
    # (when upstream is newer, the newer version is what gets built: the packaged one is already outdated)
    if cfg.include_current and up.state != "newer" and current not in [x[0] for x in out]:
        base = current.split("+git")[0] if up.state in ("up-to-date", "older") else current
        out.append((up.latest if up.state == "up-to-date" and up.latest else base, "bootstrap: current upstream version"))
    return out


def run_weekly(cfg: WeeklyConfig) -> Report:
    now = cfg.clock()
    report = Report(now.strftime(au.FMT))
    targets = load_targets(cfg.policy_dir)
    store = Store(cfg.state_dir / "state", clock=cfg.clock)
    auth_store = au.AuthorizationStore(cfg.state_dir / "authorizations")
    snaps = _snapshot_cache(cfg)
    pdigest = policy_digest(cfg.policy_dir)
    priv = au.load_private(cfg.private_key) if cfg.private_key else None
    pub = au.load_public(cfg.public_key)

    # 1. discovery: every pkg-* repository is inspected; invalid ones are reported, never silently dispatched
    repos = [(r, discovery.check(r)) for r in discovery.local_repos(cfg.repos_dir)]
    enrolled = [(r, e) for r, e in repos if e.enrolled and (not cfg.only or r.name in cfg.only)]
    report.not_enrolled = {r.name: e.reasons for r, e in repos if not e.enrolled}
    nodes = {r.name: load_source(cfg.repos_dir / r.name / "debian", r.name) for r, _ in enrolled}
    graph = build_graph(list(nodes.values()), cfg.arch)
    waves, cycles = graph.schedule()
    by_source = {n.source: n.repo for n in nodes.values()}
    good_this_run: dict[tuple[str, str], str] = {}         # (source, target) -> final state of its candidate in this run
    pool_dirs = tuple(cfg.repos_dir / by_source[s] / "debian" for s in by_source)
    for cyc in cycles:
        report.add(kind="cycle", sources=cyc, state="BLOCKED_DEPENDENCY", reason="dependency cycle: held, dependencies are not weakened")

    # 2. per wave, per package, per target: independent failures stay independent
    order = [by_source[s] for wave in waves for s in wave]
    for repo_name in order:
        node = nodes[repo_name]
        repo_dir = cfg.repos_dir / repo_name
        try:
            pcfg = menta_toml.load(repo_dir / "debian")
            up = cfg.resolve_upstream(repo_dir)
        except Exception as e:                            # noqa: BLE001
            report.add(kind="package", repo=repo_name, state="REVIEW", reason=f"cannot resolve upstream: {type(e).__name__}: {e}")
            continue
        if up.state in ("malformed-watch", "error", "needs-policy", "no-watch"):
            report.add(kind="package", repo=repo_name, state="REVIEW", reason=f"upstream unresolved ({up.state}): {up.detail}")
            continue
        for tname in cfg.targets:
            chain = resolve_chain(targets, tname)
            native = chain[0]
            if not pcfg.applies_to(native.base, native.name):
                continue
            for version, why in _versions_to_build(cfg, store, node, up, native.base):
                key = {"repo": repo_name, "source": node.source, "target": native.base, "upstream": version, "why": why}
                try:
                    report.add(**key, **_process(cfg, store, auth_store, priv, pub, snaps, targets, native, repo_dir, node, version, pdigest,
                                                 pool_dirs, graph, good_this_run, by_source, now))
                except Exception as e:                    # noqa: BLE001 - isolation: an unexpected crash is this candidate's INFRA_ERROR only
                    report.add(**key, state="INFRA_ERROR", reason=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-600:])

    # 3. reconcile whatever is in flight (this run's dispatches and earlier ones)
    if cfg.transport is not None:
        gate = cfg.final_gate or (lambda b, body, rec: default_final_gate(b, body, rec, cfg.policy_dir, cfg.snapshot_provider and (lambda t: cfg.snapshot_provider(t)), pool_dirs))
        outs = reconcile_all(store, auth_store, cfg.transport, pub, cfg.work_dir / "fetched", gate, cfg.clock())
        report.reconciled = {cid: {"state": o.state, "reason": o.reason, "notes": o.notes} for cid, o in outs.items()}
    return report


def _process(cfg, store, auth_store, priv, pub, snaps, targets, native: Target, repo_dir: Path, node, version, pdigest, pool_dirs, graph, good_this_run,
             by_source, now) -> dict:
    # prerequisite handling: wait for in-flight prerequisites, block on failed ones; unrelated packages never wait
    for dep_repo in graph.edges.get(node.source, ()):
        st = good_this_run.get((dep_repo, native.base))
        if st in ("FAIL", "REVIEW", "INFRA_ERROR", "BLOCKED_DEPENDENCY"):
            return {"state": "BLOCKED_DEPENDENCY", "reason": f"prerequisite {dep_repo} is {st} in this run"}
        if st in ("AUTHORIZED", "DISPATCHED", "BUILT"):
            return {"state": "DEFERRED", "reason": f"waiting for prerequisite {dep_repo} ({st}); picked up by a later run"}
    try:
        commit = packaging_commit(repo_dir)
    except SourceError as e:
        return {"state": "REVIEW", "reason": str(e)}
    work = cfg.work_dir / f"{node.source}-{version}-{native.base}"
    try:
        tarball, url = cfg.fetch_source(repo_dir, version, work / "upstream")
    except (FetchError, OSError) as e:
        return {"state": "INFRA_ERROR", "reason": f"source acquisition failed: {e}"}
    sha = sha256_file(tarball)
    variant = "+subprojects" if str(tarball) in upstream_fetch.COMPLETED else ""     # a tarball we completed is compared with its own kind
    same, first = store.note_source(node.source, version + variant, content_digest(tarball))
    if not same:
        good_this_run[(node.source, native.base)] = "REVIEW"
        return {"state": "REVIEW", "reason": f"upstream asset for {node.source} {version} changed ({first[:12]} -> {sha[:12]}): quarantined, never accepted automatically"}
    snap = snaps(native)
    cand = {"schema_version": 1, "source_package": node.source, "upstream_version": version, "source_sha256": sha, "packaging_commit": commit,
            "target": native.base, "architecture": cfg.arch, "environment_digest": snap.digest(), "policy_digest": pdigest}
    cid = candidate_id(cand)
    need, why = store.needs_work(cand, cid, snap.digest())
    if not need:
        good_this_run.setdefault((node.source, native.base), "VERIFIED" if "built" in why else "SKIPPED")
        return {"state": "SKIPPED", "reason": why, "candidate_id": cid}
    held = store.create(cid, cand, node.repo, version, snap.digest())
    if held["state"] == "DISCOVERED":
        store.transition(cid, "VALIDATING", "preflight validation", expect="DISCOVERED")
    else:                                                          # the same work is being retried (transient failure): it re-enters at validation
        store.transition(cid, "VALIDATING", f"retry after {held['state']}", expect=held["state"], rules_revision=RULES_REVISION)
    pool_debs = tuple(sorted((cfg.state_dir / "pool").glob("*/*.deb")))
    shutil.rmtree(work / "preflight", ignore_errors=True)          # every attempt starts clean: leftovers of an earlier attempt must never leak into this one
    try:
        run = cfg.preflight(repo_dir, tarball, sha, version, native.name, work / "preflight", cfg.arch, production=False, pool_dirs=pool_dirs,
                            pool_debs=pool_debs, snapshot_provider=lambda t: snap, policy_dir=cfg.policy_dir)
    except Exception as e:                                          # noqa: BLE001 - a crash is a transient infrastructure error of THIS candidate, retried next run
        store.transition(cid, "INFRA_ERROR", f"preflight crashed: {type(e).__name__}: {str(e)[:200]}", expect="VALIDATING")
        raise
    summary = [{"rule": r.rule_id, "status": r.status, "summary": r.summary[:160]} for r in run.results if r.status not in ("PASS", "NOT_APPLICABLE", "INFO")]
    if run.candidate_id and run.candidate_id != cid:
        raise RuntimeError(f"candidate id drift between decision and preflight ({cid[:19]} vs {run.candidate_id[:19]})")
    if run.state != "BUILT":
        state = run.state if run.state in ("FAIL", "REVIEW", "INFRA_ERROR", "BLOCKED_DEPENDENCY") else "FAIL"
        store.transition(cid, state, f"preflight {run.state}", expect="VALIDATING", evidence={"preflight": summary})
        good_this_run[(node.source, native.base)] = state
        return {"state": state, "reason": f"preflight {run.state}", "candidate_id": cid, "findings": summary}
    if priv is None:
        store.transition(cid, "REVIEW", "no signing key configured: cannot authorize", expect="VALIDATING")
        return {"state": "REVIEW", "reason": "no signing key", "candidate_id": cid}
    used = run.probe.used.target if run.probe and run.probe.used else native.name
    if cfg.mirror is not None:
        try:                       # the worker must get EXACTLY the bytes that were validated, whatever the origin serves later (GitHub regenerates tag archives)
            url = cfg.mirror(tarball, sha)
        except Exception as e:     # noqa: BLE001
            store.transition(cid, "INFRA_ERROR", f"source mirror failed: {type(e).__name__}: {str(e)[:150]}", expect="VALIDATING")
            return {"state": "INFRA_ERROR", "reason": f"source mirror failed: {e}", "candidate_id": cid}
    try:
        rec = au.issue(priv, repository=f"{cfg.org}/{repo_dir.name}", workflow=cfg.workflow, candidate={**cand, "environment_digest": snap.digest()}, candidate_id=cid,
                       build_environment=used, version=authorized_version(run.version, native, targets[used]), source={"url": url if url.startswith("https://") else "https://invalid.example/" + tarball.name,
                       "sha256": sha, "filename": tarball.name},
                       dependency_snapshot={"archive_digest": snap.digest(), "pool": [{"package": d.name.split("_")[0], "version": d.name.split("_")[1],
                                                                                      "sha256": sha256_file(d)} for d in pool_debs],
                                            **({"menta_channel": run.menta_channel} if run.menta_channel else {})},
                       results=run.results, now=now)
    except au.AuthorizationError as e:
        store.transition(cid, "REVIEW", f"not authorizable: {e}", expect="VALIDATING")
        good_this_run[(node.source, native.base)] = "REVIEW"
        return {"state": "REVIEW", "reason": str(e), "candidate_id": cid}
    auth_store.put(rec)
    store.transition(cid, "AUTHORIZED", "preflight passed", expect="VALIDATING", authorization_id=rec["authorization_id"], evidence={"preflight": summary})
    good_this_run[(node.source, native.base)] = "AUTHORIZED"
    if not cfg.dispatch_enabled or cfg.transport is None:
        return {"state": "AUTHORIZED", "reason": "dry run: authorized but not dispatched", "candidate_id": cid, "authorization_id": rec["authorization_id"]}
    if cfg.publish_authorization is not None:
        try:
            cfg.publish_authorization(rec)
        except Exception as e:                 # noqa: BLE001 - a worker that cannot fetch its authorization would fail anyway: do not dispatch it
            store.transition(cid, "INFRA_ERROR", f"authorization could not be published: {type(e).__name__}: {str(e)[:150]}", expect="AUTHORIZED")
            good_this_run[(node.source, native.base)] = "INFRA_ERROR"
            return {"state": "INFRA_ERROR", "reason": f"authorization could not be published: {e}", "candidate_id": cid}
    try:
        dispatch(store, auth_store, cfg.transport, cid, pub, now, cfg.ref)
    except (DispatchRefused, TransportError) as e:
        good_this_run[(node.source, native.base)] = "INFRA_ERROR"
        return {"state": store.get(cid)["state"], "reason": str(e), "candidate_id": cid}
    good_this_run[(node.source, native.base)] = "DISPATCHED"
    return {"state": "DISPATCHED", "reason": "dispatched", "candidate_id": cid, "authorization_id": rec["authorization_id"]}
