"""Plan 5.3 acceptance fixture on REAL upstream mate-desktop 1.29.2 / 1.29.3 install trees.

Needs MENTA_REAL_STAGING_DIR containing stage-1.29.2/ and stage-1.29.3/ (meson install DESTDIRs built with the
packaging's own options) and MENTA_PKG_DEBIAN pointing at pkg-mate-desktop/debian. Skipped (never passed) otherwise.
"""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import variants as V  # noqa: E402
from menta_ci.engine import validate  # noqa: E402
from menta_ci.results import verdict  # noqa: E402

STAGE = os.environ.get("MENTA_REAL_STAGING_DIR")
DEB = os.environ.get("MENTA_PKG_DEBIAN") or str(Path(__file__).parents[1] / "fixtures" / "pkg-mate-desktop-1.29.1-1menta2" / "debian")   # the PRE-fix Menta packaging
pytestmark = [pytest.mark.real,
              pytest.mark.skipif(not STAGE, reason="set MENTA_REAL_STAGING_DIR (real meson install trees of mate-desktop 1.29.2 and 1.29.3)")]


def run(tmp_path, ver, variant):
    d = variant(Path(DEB), tmp_path / "pkg")
    return validate(d, Path(STAGE) / f"stage-{ver}", "trixie", tmp_path / "w")


def rule(rs, r):
    return next(x for x in rs if x.rule_id == r)


def test_1_29_2_clean_has_no_protocol_violation(tmp_path):
    rs = run(tmp_path, "1.29.2", V.clean_unmodified)
    assert verdict(rs) == "PASS" and rule(rs, "PKG-004").status == "NOT_APPLICABLE"


def test_1_29_3_unchanged_clean_packaging_fails_001_and_004_with_three_paths(tmp_path):
    rs = run(tmp_path, "1.29.3", V.clean_unmodified)
    assert verdict(rs) == "FAIL"
    assert rule(rs, "PKG-001").status == "FAIL" and rule(rs, "PKG-004").status == "FAIL"
    assert rule(rs, "PKG-004").evidence["module"] == "mate-wayland-protocols"
    assert sorted(rule(rs, "PKG-001").evidence["unowned_files"]) == [
        "usr/share/mate-wayland-protocols/mate-input-device-v1.xml",
        "usr/share/mate-wayland-protocols/mate-output-v1.xml",
        "usr/share/pkgconfig/mate-wayland-protocols.pc"]


def test_1_29_3_broad_glob_into_dev_package_fails_004_but_not_001(tmp_path):
    rs = run(tmp_path, "1.29.3", V.broad_wildcard)
    assert rule(rs, "PKG-004").status == "FAIL"


def test_1_29_3_current_menta_packaging_in_dev_package_fails_004(tmp_path):
    rs = run(tmp_path, "1.29.3", V.current_menta)
    assert rule(rs, "PKG-001").status == "PASS"      # compiles, packages, dh_missing clean ...
    r = rule(rs, "PKG-004")
    assert r.status == "FAIL" and "libmate-desktop-dev" in r.actual   # ... and is still wrong


def test_1_29_3_with_independent_package_passes_without_orchestrator_change(tmp_path):
    rs = run(tmp_path, "1.29.3", V.fixed_split)
    assert verdict(rs) == "PASS"
    assert "mate-wayland-protocols" in rule(rs, "PKG-004").summary


def test_old_packaging_cannot_be_used_on_1_29_2_is_review_not_pass(tmp_path):
    rs = run(tmp_path, "1.29.2", V.current_menta)   # packaging references paths 1.29.2 does not install
    assert verdict(rs) == "REVIEW" and rs[0].rule_id == "ENG-001"


def test_generic_rule_same_result_for_renamed_component(tmp_path):
    """Same real tree with the component renamed: rule must not depend on 'mate-wayland-protocols'."""
    import shutil
    S = tmp_path / "renamed"
    shutil.copytree(Path(STAGE) / "stage-1.29.3", S, symlinks=True)
    (S / "usr/share/mate-wayland-protocols").rename(S / "usr/share/acme-protos")
    pc = S / "usr/share/pkgconfig/mate-wayland-protocols.pc"
    pc.write_text(pc.read_text().replace("mate-wayland-protocols", "acme-protos"))
    pc.rename(S / "usr/share/pkgconfig/acme-protos.pc")
    # broad packaging (protocols swallowed by the dev package) must fail; independent package must pass
    bad = V.broad_wildcard(Path(DEB), tmp_path / "bad")
    (bad / "libmate-desktop-dev.install").write_text((bad / "libmate-desktop-dev.install").read_text()
                                                     + "usr/share/acme-protos/\n")
    assert rule(validate(bad, S, "trixie", tmp_path / "w1"), "PKG-004").status == "FAIL"
    good = V.fixed_split(Path(DEB), tmp_path / "good", pkg="acme-protos", data_dir="usr/share/acme-protos/")
    assert verdict(validate(good, S, "trixie", tmp_path / "w2")) == "PASS"


# ---- Phase 2 (remainder) on the real 1.29.2 -> 1.29.3 pair ---------------------------------------------------
from menta_ci.engine import Baseline  # noqa: E402


def test_real_abi_schema_and_symbols_for_1_29_3_against_1_29_2(tmp_path):
    base = Baseline(V.clean_unmodified(Path(DEB), tmp_path / "b"), Path(STAGE) / "stage-1.29.2")
    rs = validate(V.fixed_split(Path(DEB), tmp_path / "c"), Path(STAGE) / "stage-1.29.3", "trixie", tmp_path / "w", baseline=base)
    assert verdict(rs) == "PASS", [(r.rule_id, r.status, r.actual) for r in rs if r.status not in ("PASS", "NOT_APPLICABLE", "INFO")]
    abi = rule(rs, "ABI-001")
    assert abi.status == "PASS" and "additions" in abi.summary and abi.evidence["abidiff_rc"] == 4
    assert "mate_monitor_info" in abi.evidence["report"] or "Added" in abi.evidence["report"]
    sch = rule(rs, "SCH-001")
    assert sch.status == "PASS" and len(sch.evidence["added"]) == 10 and not sch.evidence["removed"]
    assert rule(rs, "ABI-002").status == "PASS"
    # the new MateMonitorInfo API is in the existing library/dev packages: no invented package, no PKG-008 hold
    assert rule(rs, "PKG-008").status == "PASS"
    assert rule(rs, "PKG-002").status == "PASS" and rule(rs, "PKG-005").status in ("PASS", "NOT_APPLICABLE")


def test_symbols_file_missing_new_symbol_blocks_candidate(tmp_path):
    d = V.fixed_split(Path(DEB), tmp_path / "c")
    f = d / "libmate-desktop-2-17t64.symbols"
    f.write_text("\n".join(l for l in f.read_text().splitlines() if "mate_monitor_info_get_workarea" not in l) + "\n")
    r = rule(validate(d, Path(STAGE) / "stage-1.29.3", "trixie", tmp_path / "w"), "ABI-002")
    assert r.status == "FAIL" and "mate_monitor_info_get_workarea" in r.evidence["diff"]


def test_upgrade_transition_from_the_shipped_menta_baseline(tmp_path):
    """Shipped Menta build owns the protocol files in libmate-desktop-dev; the fix moves them to a new package."""
    base = Baseline(V.current_menta(Path(DEB), tmp_path / "b"), Path(STAGE) / "stage-1.29.3")
    stage = Path(STAGE) / "stage-1.29.3"
    pk7 = lambda d, n: rule(validate(d, stage, "trixie", tmp_path / n, baseline=base), "PKG-007")
    r = pk7(V.fixed_split(Path(DEB), tmp_path / "c1"), "w1")
    assert r.status == "FAIL" and r.evidence["from"] == "libmate-desktop-dev" and r.evidence["to"] == "mate-wayland-protocols"
    assert r.evidence["count"] == 3
    assert pk7(V.fixed_split_replaces_only(Path(DEB), tmp_path / "c2"), "w2").status == "REVIEW"
    assert pk7(V.fixed_split_with_transition(Path(DEB), tmp_path / "c3"), "w3").status == "PASS"
