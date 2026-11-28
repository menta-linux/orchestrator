"""The orchestrator's own verification of a worker bundle (plan 7: final gates), independent of anything the worker claims."""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from . import archive, menta_channel, menta_toml
from .graph import load_source
from .results import Result
from .targets import DEFAULT_POLICY, load_targets
from .validators import binary_rules, dependency_rules as dr


def default_final_gate(bundle: Path, body: dict, rec: dict, policy_dir: Path = DEFAULT_POLICY, snapshot_provider=None,
                       pool_dirs: tuple[Path, ...] = (), deep=None) -> list[Result]:
    targets = load_targets(policy_dir)
    t = targets[body["build_environment"]]
    arch = body["candidate"]["architecture"]
    repro = f"menta-ci verify-bundle {bundle}"
    dsc = next(iter(sorted(bundle.glob("*.dsc"))), None)
    changes = next(iter(sorted(bundle.glob("*.changes"))), None)
    bi = next(iter(sorted(bundle.glob("*.buildinfo"))), None)
    if not (dsc and changes and bi):
        return [Result("PKG-010", "FAIL", t.name, "bundle lacks .dsc/.changes/.buildinfo", {"files": sorted(p.name for p in bundle.iterdir())},
                       expected=".dsc, .changes and .buildinfo", actual="missing", reproduction=repro)]
    out = binary_rules.pkg010_consistency(bundle, dsc, body["candidate"]["source_sha256"], body["version"], t.name, t.distribution, arch, None)
    out += binary_rules.pkg009_lintian(changes, t.name)
    snap_for = snapshot_provider or (lambda tt: archive.capture(tt, arch))
    first, second = snap_for(t), snap_for(t)
    # Menta's published channel, when the authorization bound it as a dependency source: the build was allowed to use it, so the gate knows it too
    bound = body.get("dependency_snapshot", {}).get("menta_channel")
    published = None
    if bound:
        try:
            published = menta_channel.published(menta_channel.repo_for(bound["channel"], policy_dir), arch)
        except (menta_channel.ChannelError, archive.ArchiveError, OSError) as e:
            return out + [Result("BLD-002", "INFRA_ERROR", t.name, f"Menta channel {bound['channel']} unavailable for the dependency check: {str(e)[:120]}",
                                 {"error": str(e)[:300]}, expected="the bound Menta channel can be read and verified", actual=str(e)[:200],
                                 tool="menta-ci archive lock", reproduction=repro)]
    lock = archive.verify_lock(bi, t, first, second, menta_pool=(published.packages if published else None))
    if lock.ok:
        out.append(Result("BLD-002", "PASS", t.name, f"all {lock.total} build dependencies come from permitted suites {sorted(lock.by_suite)}",
                          {"by_suite": lock.by_suite}, tool="menta-ci archive lock", reproduction=repro))
    elif lock.forbidden:
        out.append(Result("BLD-002", "FAIL", t.name, "build environment contains packages from a forbidden suite", {"forbidden": lock.forbidden[:20]},
                          expected=f"only suites {list(t.permitted_suites)}", actual=f"{len(lock.forbidden)} package(s) from a Sid-like suite",
                          tool="menta-ci archive lock", reproduction=repro))
    else:
        out.append(Result("BLD-002", "REVIEW", t.name, "installed build dependencies are not (or no longer) in the current permitted indices",
                          {"unknown": lock.unknown[:20]}, expected=f"every installed package present in {list(t.permitted_suites)}",
                          actual=f"{len(lock.unknown)} unknown: the archive may have moved on since the build; re-run reconcile or rebuild",
                          tool="menta-ci archive lock", reproduction=repro))
        return out
    with tempfile.TemporaryDirectory(prefix="menta-gate-") as td:
        subprocess.run(["dpkg-source", "-x", "--no-check", str(dsc), str(Path(td) / "src")], check=True, capture_output=True)
        node = load_source(Path(td) / "src" / "debian", body["candidate"]["source_package"])
        cfg = menta_toml.load(Path(td) / "src" / "debian")
        pool = [load_source(d, d.parent.name) for d in pool_dirs if load_source(d, d.parent.name).source != node.source]
        ctx = dr.DepContext(bi, t, second, node, pool, cfg, arch, repro, policy_dir, menta_pool=set(published.packages if published else ()),
                            menta_index=(published.index_text if published else ""))
        out += dr.evaluate_build(ctx, lock)
        out.append(dr.runtime_check(ctx, sorted(bundle.glob("*.deb")), lock))
    if deep is not None and not any(r.status in ("FAIL", "REVIEW", "INFRA_ERROR") for r in out):
        from .deep_gate import deep_results           # the expensive stage runs only for a bundle that already passed the cheap gates
        out += deep_results(bundle, body, deep)
    return out
