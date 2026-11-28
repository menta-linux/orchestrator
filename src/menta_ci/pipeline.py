"""One candidate through Phase-3 gates: prepare -> source/patch gate -> probe build -> structural gate -> lock -> (production build -> final gates).

Local and dry-run: nothing is dispatched, published or pushed. Phase 4 will wrap the same steps with authorization/dispatch.
"""
from __future__ import annotations

import hashlib
import shutil
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from . import archive, dose, menta_channel, menta_toml
from .graph import load_source
from .validators import dependency_rules as dr
from .build import TargetOutcome, build_chain, resolve_chain, run_sbuild
from .candidate import candidate_id, policy_digest, sha256_file
from .engine import Baseline, validate
from .ownership import OwnershipError, compute_ownership, ownership_from_debs
from .results import Result, verdict
from .source import PreparedSource, SourceError, prepare
from .targets import DEFAULT_POLICY, Target, load_targets
from .validators import binary_rules


@dataclass
class CandidateRun:
    state: str
    candidate_id: str = ""
    version: str = ""
    results: list[Result] = field(default_factory=list)
    probe: TargetOutcome | None = None
    production: TargetOutcome | None = None
    notes: list[str] = field(default_factory=list)
    prepared: PreparedSource | None = None
    menta_channel: dict | None = None            # {channel, packages_sha256}: Menta's published channel used as a build-dependency source

    def to_dict(self) -> dict:
        return {"state": self.state, "candidate_id": self.candidate_id, "version": self.version, "notes": self.notes,
                "probe": self.probe.to_dict() if self.probe else None,
                "production": self.production.to_dict() if self.production else None,
                "results": [r.to_dict() for r in self.results]}


def _hold(state: str, run: CandidateRun, *results: Result) -> CandidateRun:
    run.results += list(results)
    run.state = state
    return run


def _gate_state(results: list[Result]) -> str | None:
    v = verdict([r for r in results if r.status != "NOT_APPLICABLE"] or [Result("PKG-001", "PASS", "-", "x")])
    return {"FAIL": "FAIL", "REVIEW": "REVIEW", "INFRA_ERROR": "INFRA_ERROR"}.get(v)


def _single_binary_tree(debs: list[Path], dest: Path) -> Path | None:
    """Unpack the only non-debug binary package: for a source that builds exactly one, it IS the install tree. None otherwise."""
    import subprocess as sp
    real = [d for d in debs if not d.name.split("_")[0].endswith("-dbgsym")]
    if len(real) != 1:
        return None
    dest.mkdir(parents=True)
    sp.run(["dpkg-deb", "-x", str(real[0]), str(dest)], check=True)
    return dest


def _extract(tarf: Path, dest: Path) -> Path:
    dest.mkdir(parents=True)
    with tarfile.open(tarf) as t:
        t.extractall(dest, filter="tar")        # our own tar stream from our own build, but still no absolute/escaping members
    return dest


def run_candidate(pkg_repo: Path, tarball: Path, source_sha256: str, upstream: str, target_name: str, workdir: Path,
                  arch: str = "amd64", baseline: Baseline | None = None, production: bool = True, accepted: tuple[str, ...] = (),
                  policy_dir: Path = DEFAULT_POLICY, pool_dirs: tuple[Path, ...] = (), pool_debs: tuple[Path, ...] = (),
                  snapshot_provider=None, menta_provider=None) -> CandidateRun:
    targets = load_targets(policy_dir)
    chain = resolve_chain(targets, target_name)
    native = chain[0]
    run = CandidateRun("DISCOVERED")
    suffixes = tuple(t.version_suffix for t in targets.values())

    # --- source preparation: verified tarball, pinned packaging commit, deterministic version ----------------------
    try:
        prep = prepare(pkg_repo, tarball, source_sha256, upstream, native, workdir / "src", accepted, suffixes)
    except SourceError as e:
        return _hold("FAIL", run, Result("PKG-010", "FAIL", native.name, f"source preparation refused: {str(e)[:120]}", {"error": str(e)},
                                         expected="authorized, intact upstream archive and pinned clean packaging", actual=str(e)[:300],
                                         reproduction=f"menta-ci candidate --repo {pkg_repo.name} --upstream {upstream}"))
    run.prepared, run.version = prep, prep.version
    snap = snapshot_provider(native) if snapshot_provider else archive.capture(native, arch)
    run.candidate_id = candidate_id({
        "schema_version": 1, "source_package": prep.source_package, "upstream_version": upstream, "source_sha256": prep.source_sha256,
        "packaging_commit": prep.packaging_commit, "target": "trixie" if native.base == "trixie" else "sid", "architecture": arch, "environment_digest": snap.digest(),
        "policy_digest": policy_digest(policy_dir)})
    run.state = "VALIDATING"

    # --- gate 1 (pre-build): stale / failing patches are packaging defects, reported not worked around ---------------
    bad = [r for r in prep.patch_results if r.status in ("FAIL", "REVIEW")]
    run.results += prep.patch_results
    if bad or prep.dsc is None:
        return _hold("FAIL", run)

    # --- Menta's own published channel (signed, verified) is a build-dependency source next to Debian ---------------
    pub = (menta_provider or (lambda ch: menta_channel.published(menta_channel.repo_for(ch, policy_dir))))(native.channel)
    menta_repo = menta_channel.repo_for(native.channel, policy_dir) if pub else None
    run.menta_channel = {"channel": native.channel, "packages_sha256": pub.packages_sha256} if pub else None

    # --- probe build with the shared engine; the pre-split install tree is exported for structural validation -------
    probe = build_chain(prep.dsc, chain, workdir / "probe", arch, export=True, extra_packages=pool_debs, menta_repo=menta_repo)
    run.probe = probe
    if probe.state != "BUILT":
        last = probe.attempts[-1]
        held = []
        if last.export is not None and last.failed_in_dh_missing:
            # the real build died in dh_missing: the pre-split tree is complete, so report the structured evidence
            tree = _extract(last.export, workdir / "probe-install-tree")
            held += validate(prep.srcdir / "debian", tree, native.name, workdir / "own", baseline=baseline, arch=arch, hooks_applied=True)
        held.append(Result("BLD-005", "INFRA_ERROR" if probe.state == "INFRA_ERROR" else "REVIEW" if probe.state ==
                     "BLOCKED_DEPENDENCY" else "FAIL", native.name, f"probe build {probe.state}: {probe.reason[:120]}",
                     {"attempts": [a.to_dict() for a in probe.attempts]}, expected="probe build succeeds in a permitted target",
                     actual=probe.reason[:300], reproduction=" ".join(last.command)))
        return _hold(probe.state, run, *held)
    used = probe.used
    assert used is not None
    derived_tree = used.export is None
    if used.export is None:
        # the package installs straight into debian/<pkg> (no debian/tmp). With ONE binary package that tree is exactly the built package's
        # contents, so derive it from the .deb instead of asking packagers for a workaround; several binaries cannot be told apart this way.
        tree = _single_binary_tree(used.debs, workdir / "probe-install-tree")
        if tree is None:
            return _hold("REVIEW", run, Result("ENG-001", "REVIEW", native.name, "pre-split install tree unavailable after a successful build",
                                               {"attempt": used.to_dict()}, expected="debian/tmp holds the upstream install tree",
                                               actual="the build produced no debian/tmp and has several binary packages: ownership cannot be verified against upstream's installation",
                                               tool="menta-ci probe export", reproduction=" ".join(used.command)))
        used.export = tree
    staging = used.export if used.export.is_dir() else _extract(used.export, workdir / "probe-install-tree")
    res = validate(prep.srcdir / "debian", staging, native.name, workdir / "own", baseline=baseline, arch=arch, hooks_applied=True,
                   built_debs=list(used.debs), ground_truth_from_debs=derived_tree)
    run.results += res

    # --- dependency-environment lock: nothing outside the permitted suites, no Sid in a Stable target ----------------
    used_target = next(t for t in chain if t.name == used.target)
    after = archive.capture(used_target, arch)
    before = archive.capture(used_target, arch) if used_target is not native else snap
    forbidden = None
    pool_versions: dict[str, set[str]] = {}
    for d in pool_debs:
        import subprocess as _sp
        n, v = _sp.run(["dpkg-deb", "-f", str(d), "Package", "Version"], capture_output=True, text=True, check=True).stdout.split("\n")[:2]
        pool_versions.setdefault(n.split(": ")[1], set()).add(v.split(": ")[1])
    for n, vs in pub.packages.items():
        pool_versions.setdefault(n, set()).update(vs)
    lock = archive.verify_lock(used.buildinfo, used_target, before, after, menta_pool=pool_versions or None)
    if not lock.ok and used_target.forbidden_suites:
        try:
            forbidden = archive.capture(used_target, arch, suites=used_target.forbidden_suites[:1])
            lock = archive.verify_lock(used.buildinfo, used_target, before, after, forbidden=forbidden, menta_pool=pool_versions or None)
        except Exception:
            pass
    if lock.ok:
        run.results.append(Result("BLD-002", "PASS", used_target.name,
                                  f"all {lock.total} build dependencies come from permitted suites {sorted(lock.by_suite)}",
                                  {"by_suite": lock.by_suite}, tool="menta-ci archive lock", reproduction=f"menta-ci lock {used.buildinfo}"))
    else:
        run.results.append(Result("BLD-002", "FAIL", used_target.name, "build environment contains packages outside the permitted sources",
                                  {"unknown": lock.unknown[:20], "from_forbidden_suite": lock.forbidden[:20]},
                                  expected=f"only suites {list(used_target.permitted_suites)}",
                                  actual=f"{len(lock.unknown)} unknown, {len(lock.forbidden)} from forbidden suites",
                                  tool="menta-ci archive lock", reproduction=f"menta-ci lock {used.buildinfo}"))
    if lock.backports:
        run.results.append(Result("BLD-003", "INFO", used_target.name, f"{len(lock.backports)} build dependencies came from {used_target.backports_suite}",
                                  {"backports": lock.backports}, tool="menta-ci archive lock", reproduction=f"menta-ci lock {used.buildinfo}"))
    # --- dependency boundaries (DEP-001..005): provenance always; backports must be minimal, unambiguous and non-core ----
    cfg = menta_toml.load(prep.srcdir / "debian")
    node = load_source(prep.srcdir / "debian", pkg_repo.name)
    pool = [load_source(d, d.parent.name) for d in pool_dirs if load_source(d, d.parent.name).source != node.source]
    repro = f"menta-ci candidate --repo {pkg_repo.name} --upstream {upstream} --target {target_name}"
    dep_ctx = dr.DepContext(used.buildinfo, used_target, after, node, pool, cfg, arch, repro, policy_dir, menta_pool=set(pool_versions), menta_index=pub.index_text)
    run.results += dr.evaluate_build(dep_ctx, lock)
    held = _gate_state(run.results)
    if held:
        return _hold(held, run)

    if not production:
        run.state = "BUILT"
        return run

    # --- "worker" build (same engine, same inputs) + final binary verification --------------------------------------
    prod = build_chain(prep.dsc, [used_target], workdir / "production", arch, extra_packages=pool_debs, menta_repo=menta_repo)
    run.production = prod
    if prod.state != "BUILT":
        return _hold(prod.state, run, Result("BLD-005", "FAIL", used_target.name, "worker build failed after a passing probe", {"reason": prod.reason},
                                             expected="same engine, same inputs, same result", actual=prod.reason[:300],
                                             reproduction=" ".join(prod.attempts[-1].command)))
    out = prod.used
    try:
        predicted = (ownership_from_debs(prep.srcdir / "debian", staging, list(used.debs), workdir / "own2") if derived_tree
                     else compute_ownership(prep.srcdir / "debian", staging, workdir / "own2", hooks_applied=True))
    except OwnershipError:
        predicted = None
    final = [*binary_rules.pkg010_consistency(out.changes.parent, prep.dsc, prep.source_sha256, prep.version, used_target.name,
                                              used_target.distribution, arch, predicted),
             *binary_rules.pkg009_lintian(out.changes, used_target.name)]
    same = sorted(p.name for p in probe.used.debs) == sorted(p.name for p in out.debs) and all(
        sha256_file(a) == sha256_file(b) for a, b in zip(sorted(probe.used.debs), sorted(out.debs)))
    final.append(dr.runtime_check(dep_ctx, out.debs, lock))
    final.append(Result("BLD-004", "INFO", used_target.name, "probe and worker builds are bit-for-bit identical" if same else
                        "probe and worker builds differ byte-wise (semantic checks decide, reproducibility is not a gate)",
                        {"identical": same}, tool="sha256", reproduction="diffoscope <probe .deb> <worker .deb>"))
    run.results += final
    held = _gate_state(run.results)
    run.state = held or "BUILT"
    return run
