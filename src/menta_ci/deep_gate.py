"""Phase 5 deep verification of a built bundle: installation/removal/purge, upgrade from the published baseline, settings survival,
autopkgtest, whole-set installability. Nothing here passes by omission: an untestable upgrade is NOT_APPLICABLE *with the reason*."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import archive, autopkgtest_runner, chroot_env, piuparts_runner, repo_validation, upgrade
from .results import Result
from .targets import DEFAULT_POLICY, Target, load_targets


@dataclass
class DeepConfig:
    workdir: Path
    baseline_debs: Callable[[str, Target], list[Path] | None] = lambda source, target: None    # published channel content for this source
    policy_dir: Path = DEFAULT_POLICY
    snapshot_provider: Callable | None = None
    run_piuparts: bool = True
    run_autopkgtest: bool = True


def deep_results(bundle: Path, body: dict, cfg: DeepConfig) -> list[Result]:
    targets = load_targets(cfg.policy_dir)
    t = targets[body["build_environment"]]
    arch = body["candidate"]["architecture"]
    src = body["candidate"]["source_package"]
    repro = f"menta-ci deep-verify --bundle {bundle}"
    debs = [d for d in sorted(bundle.glob("*.deb")) if not d.name.split("_")[0].endswith("-dbgsym")]
    dsc = next(iter(sorted(bundle.glob("*.dsc"))), None)
    base = chroot_env.base_tarball(t.suite)
    with_bpo = bool(t.backports_suite)
    out: list[Result] = []
    if cfg.run_piuparts:
        out += piuparts_runner.run(debs, t, base, cfg.workdir / "piuparts", repro)
    out += upgrade.purge_reinstall_test(debs, t, base, cfg.workdir / "purge", repro, with_backports=with_bpo, policy_dir=cfg.policy_dir)
    baseline = cfg.baseline_debs(src, t)
    if baseline:
        out += upgrade.upgrade_test(baseline, debs, t, base, cfg.workdir / "upgrade", repro, with_backports=with_bpo).results
        out += upgrade.settings_survival_test(baseline, debs, t, base, cfg.workdir / "settings", repro)
    else:
        why = f"no published baseline of source {src} for {t.name}: first publication, so only installation (not upgrade) can be tested"
        out += [Result("UPG-002", "NOT_APPLICABLE", t.name, why, {}, tool="menta-ci deep_gate", reproduction=repro),
                Result("MIG-002", "NOT_APPLICABLE", t.name, why, {}, tool="menta-ci deep_gate", reproduction=repro)]
    if cfg.run_autopkgtest:
        if dsc is None:
            out.append(Result("TST-001", "FAIL", t.name, "bundle has no .dsc: autopkgtest cannot run", {}, expected=".dsc in the bundle", actual="missing", reproduction=repro))
        else:
            out += autopkgtest_runner.run(debs, dsc, t, base, cfg.workdir / "autopkgtest", repro, cfg.policy_dir)
    snap = (cfg.snapshot_provider or (lambda tt: archive.capture(tt, arch)))(t)
    out += repo_validation.validate_set(debs, t, snap, repro, arch)
    return out
