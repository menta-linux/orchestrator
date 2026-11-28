"""validate: run all structural validators for one candidate. Deterministic; same inputs -> same results."""
from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

from .candidate import tree_digest
from .debian import SourceControl, parse_control
from .detectors import protocol
from .ownership import Ownership, OwnershipError, compute_ownership, ownership_from_debs
from .results import Result, validate_results
from .validators import abi_rules, interface_rules as iface, ownership_rules as rules, schema_rules


@dataclass(frozen=True)
class Baseline:
    """The previously accepted candidate under an equivalent environment."""
    debian_dir: Path
    staging: Path


def _review(target, msg, err, cand, repro):
    return [Result("ENG-001", "REVIEW", target, msg, {"error": err}, expected="dh_install/dh_missing evaluate cleanly on the install tree",
                   actual=err, candidate_digest=cand, tool="dh_install", reproduction=repro)]


def validate(debian_dir: Path, staging: Path, target: str, workdir: Path | None = None,
             baseline: Baseline | None = None, arch: str = "amd64", hooks_applied: bool = False,
             built_debs: list[Path] | None = None, ground_truth_from_debs: bool = False) -> list[Result]:
    repro = f"menta-ci validate --packaging {debian_dir} --staging {staging} --target {target}"
    cand = tree_digest(staging)
    try:
        ctl = parse_control(debian_dir)
    except (OSError, ValueError) as e:
        return [Result("ENG-001", "REVIEW", target, "debian/control could not be parsed", {"error": str(e)},
                       expected="valid debian/control", actual=str(e), reproduction=repro)]
    with tempfile.TemporaryDirectory(prefix="menta-ci-") as td:
        td = Path(td)
        base_own: Ownership | None = None
        base_ctl: SourceControl | None = None
        try:
            if ground_truth_from_debs and built_debs:
                # the install tree was derived from the one built package (no debian/tmp existed): what that .deb ships is the ground truth
                own = ownership_from_debs(debian_dir, staging, built_debs, td / "debs")
            else:
                own = compute_ownership(debian_dir, staging, workdir or td / "cand", hooks_applied)
        except OwnershipError as e:
            if built_debs and "overrides" in str(e):
                own = ownership_from_debs(debian_dir, staging, built_debs, td / "debs")     # the override ran in the real build: judge its outcome
            else:
                return _review(target, "pre-split install inventory could not be established reliably", str(e), cand, repro)
        if baseline:
            try:
                base_own = compute_ownership(baseline.debian_dir, baseline.staging, td / "base")
                base_ctl = parse_control(baseline.debian_dir)
            except (OwnershipError, OSError, ValueError) as e:
                return _review(target, "baseline inventory could not be established; refusing to compare against nothing", str(e), cand, repro)
        res = [rules.pkg001_missing(own, target, repro), rules.pkg006_duplicates(own, target, repro),
               *iface.pkg002_libraries(staging, own, ctl, target, repro),
               *iface.pkg003_pkgconfig(staging, own, ctl, target, repro),
               *rules.pkg004_protocols(staging, own, ctl, target, repro),
               *iface.pkg005_outputs(own, staging, ctl, arch, target, repro),
               *abi_rules.abi002_symbols(own, target, repro),
               *schema_rules.sch001(baseline.staging if baseline else None, staging, target, repro)]
        if own.uncertain:
            res.append(Result("ENG-002", "REVIEW", target, f"{len(own.uncertain)} installed file(s) were moved by a custom install step and their owning package cannot be determined",
                              {"files": own.uncertain[:20]}, expected="each upstream-installed file is traceable to exactly one package",
                              actual=f"ambiguous: {own.uncertain[:3]}", tool="menta-ci ownership_from_debs", reproduction=repro))
        if baseline and base_own and base_ctl:
            claimed = {c.module for c in protocol.detect(staging)}
            res += [*iface.pkg007_transitions(base_own, own, base_ctl, ctl, target, repro),
                    *iface.pkg008_new_interfaces(baseline.staging, base_own, staging, own, claimed, target, repro),
                    *abi_rules.abi001(baseline.staging, staging, target, repro)]
    for r in res:
        r.candidate_digest = cand
    validate_results(res)
    return res
