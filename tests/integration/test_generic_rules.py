"""Rules proven generic: arbitrary synthetic names, positive/negative controls, malformed data."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci.engine import validate  # noqa: E402
from menta_ci.results import verdict  # noqa: E402

MOD = "qux-wl-protos"  # deliberately unrelated to any real package


def by_rule(rs, rule):
    return [r for r in rs if r.rule_id == rule]


def run(tmp_path, packages, installs, **stage_kw):
    d = synth.make_debian(tmp_path / "debian", packages, installs)
    s = synth.make_stage(tmp_path / "stage", MOD, **stage_kw)
    return validate(d, s, "trixie", tmp_path / "w")


DEV = {"zz-dev": {"arch": "any"}}


def test_broad_install_into_dev_fails_pkg004_even_though_dh_missing_is_clean(tmp_path):
    rs = run(tmp_path, DEV, {"zz-dev": ["usr/include/", "usr/share/"]})
    assert by_rule(rs, "PKG-001")[0].status == "PASS"           # nothing unowned
    r = by_rule(rs, "PKG-004")[0]
    assert r.status == "FAIL" and MOD in r.summary
    assert verdict(rs) == "FAIL"


def test_independent_package_passes(tmp_path):
    pk = {**DEV, "zz-protos": {"arch": "all"}}
    rs = run(tmp_path, pk, {"zz-dev": ["usr/include/"], "zz-protos": [f"usr/share/{MOD}/", f"usr/share/pkgconfig/{MOD}.pc"]})
    assert verdict(rs) == "PASS"
    assert by_rule(rs, "PKG-004")[0].status == "PASS"


def test_unowned_component_fails_both_rules(tmp_path):
    rs = run(tmp_path, DEV, {"zz-dev": ["usr/include/"]})
    assert by_rule(rs, "PKG-001")[0].status == "FAIL" and by_rule(rs, "PKG-004")[0].status == "FAIL"
    assert len(by_rule(rs, "PKG-001")[0].evidence["unowned_files"]) == 3


def test_arch_any_owner_fails_even_without_libs(tmp_path):
    pk = {"zz-protos": {"arch": "any"}}
    rs = run(tmp_path, pk, {"zz-protos": [f"usr/share/{MOD}/", f"usr/share/pkgconfig/{MOD}.pc"]}, with_lib=False)
    r = by_rule(rs, "PKG-004")[0]
    assert r.status == "FAIL" and r.evidence["problems"] == [
        "owner zz-protos is Architecture: any, component data is architecture-independent"]


def test_arch_all_owner_that_also_ships_headers_fails(tmp_path):
    pk = {"zz-both": {"arch": "all"}}
    rs = run(tmp_path, pk, {"zz-both": [f"usr/share/{MOD}/", f"usr/share/pkgconfig/{MOD}.pc", "usr/include/"]})
    r = by_rule(rs, "PKG-004")[0]
    assert r.status == "FAIL" and len(r.evidence["problems"]) == 1 and "not independently consumable" in r.evidence["problems"][0]


def test_component_split_across_two_independent_packages_fails(tmp_path):
    pk = {"zz-a": {"arch": "all"}, "zz-b": {"arch": "all"}}
    rs = run(tmp_path, pk, {"zz-a": [f"usr/share/pkgconfig/{MOD}.pc"], "zz-b": [f"usr/share/{MOD}/"]}, with_lib=False)
    r = by_rule(rs, "PKG-004")[0]
    assert r.status == "FAIL" and r.evidence["problems"] == ["component split across packages ['zz-a', 'zz-b']"]


def test_negative_control_new_header_in_existing_library_needs_no_new_package(tmp_path):
    d = synth.make_debian(tmp_path / "debian", DEV, {"zz-dev": ["usr/include/"]})
    s = tmp_path / "stage"
    (s / "usr/include/zz").mkdir(parents=True)
    (s / "usr/include/zz/zz.h").write_text("int a;\n")
    (s / "usr/include/zz/new_feature.h").write_text("int b;\n")  # new file, same component
    rs = validate(d, s, "trixie", tmp_path / "w")
    assert verdict(rs) == "PASS" and by_rule(rs, "PKG-004")[0].status == "NOT_APPLICABLE"


def test_malformed_protocol_xml_fails(tmp_path):
    pk = {"zz-protos": {"arch": "all"}}
    rs = run(tmp_path, pk, {"zz-protos": [f"usr/share/{MOD}/", f"usr/share/pkgconfig/{MOD}.pc"]},
             bad_xml=True, with_lib=False)
    r = by_rule(rs, "PKG-004")[0]
    assert r.status == "FAIL" and "malformed" in r.summary


def test_duplicate_ownership_fails_pkg006(tmp_path):
    pk = {"zz-a": {"arch": "all"}, "zz-b": {"arch": "all"}}
    rs = run(tmp_path, pk, {"zz-a": ["usr/include/"], "zz-b": ["usr/include/", f"usr/share/{MOD}/", f"usr/share/pkgconfig/{MOD}.pc"]})
    assert by_rule(rs, "PKG-006")[0].status == "FAIL"


def test_unreplayable_override_is_review_not_pass(tmp_path):
    d = synth.make_debian(tmp_path / "debian", DEV, {"zz-dev": ["usr/include/"]})
    (d / "rules").write_text("#!/usr/bin/make -f\n%:\n\tdh $@\noverride_dh_install:\n\tdh_install\n")
    s = synth.make_stage(tmp_path / "stage", MOD)
    rs = validate(d, s, "trixie", tmp_path / "w")
    assert verdict(rs) == "REVIEW" and rs[0].rule_id == "ENG-001"


def test_results_are_deterministic(tmp_path):
    a = run(tmp_path / "a", DEV, {"zz-dev": ["usr/include/", "usr/share/"]})
    b = run(tmp_path / "b", DEV, {"zz-dev": ["usr/include/", "usr/share/"]})
    strip = lambda rs: [{k: v for k, v in r.to_dict().items() if k != "reproduction"} for r in rs]
    assert strip(a) == strip(b)


# ---------------- packages that override dh_install: judged on what the real build shipped ----------------
def _deb(tmp, name, files, extra=""):
    import subprocess
    root = tmp / f"debroot-{name}"
    (root / "DEBIAN").mkdir(parents=True)
    (root / "DEBIAN/control").write_text(f"Package: {name}\nVersion: 1.0\nArchitecture: all\nMaintainer: T <t@e.org>\nDescription: t\n{extra}")
    for f, c in files.items():
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text(c)
    out = tmp / f"{name}_1.0_all.deb"
    subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(root), str(out)], check=True, capture_output=True)
    return out


def _override_case(tmp, shipped, tmp_tree, not_installed=None):
    d = synth.make_debian(tmp / "debian", {"zz-data": {"arch": "all"}}, {})
    (d / "rules").write_text("#!/usr/bin/make -f\n%:\n\tdh $@\noverride_dh_install:\n\tdh_install --exclude=foo\n")
    if not_installed:
        (d / "not-installed").write_text("\n".join(not_installed) + "\n")
    stage = tmp / "stage"
    for f in tmp_tree:
        (stage / f).parent.mkdir(parents=True, exist_ok=True)
        (stage / f).write_text("x")
    return d, stage, [_deb(tmp, "zz-data", {f: "x" for f in shipped})]


def test_override_dh_install_is_review_without_built_packages_and_judged_with_them(tmp_path):
    d, s, debs = _override_case(tmp_path, ["usr/share/zz/a"], ["usr/share/zz/a"])
    assert validate(d, s, "trixie", tmp_path / "w1")[0].rule_id == "ENG-001"                      # nothing to judge by: REVIEW, as before
    rs = validate(d, s, "trixie", tmp_path / "w2", built_debs=debs)
    assert verdict(rs) == "PASS" and by_rule(rs, "PKG-001")[0].status == "PASS"


def test_a_file_the_override_failed_to_ship_is_still_a_pkg001_failure(tmp_path):
    d, s, debs = _override_case(tmp_path, ["usr/share/zz/a"], ["usr/share/zz/a", "usr/share/zz/forgotten"])
    r = by_rule(validate(d, s, "trixie", tmp_path / "w", built_debs=debs), "PKG-001")[0]
    assert r.status == "FAIL" and r.evidence["unowned_files"] == ["usr/share/zz/forgotten"]


def test_not_installed_entries_and_compressed_payloads_are_respected(tmp_path):
    d, s, debs = _override_case(tmp_path, ["usr/share/man/man1/zz.1.gz"], ["usr/share/man/man1/zz.1", "usr/share/zz/skip/x"], not_installed=["usr/share/zz/skip"])
    assert by_rule(validate(d, s, "trixie", tmp_path / "w", built_debs=debs), "PKG-001")[0].status == "PASS"


def test_other_ownership_errors_are_not_masked_by_the_fallback(tmp_path):
    d, s, debs = _override_case(tmp_path, ["usr/share/zz/a"], ["usr/share/zz/a"])
    (d / "zz-data.install").write_text("usr/share/does/not/exist\n")                             # a replayable error (dh_install failure), not an override
    (d / "rules").write_text("#!/usr/bin/make -f\n%:\n\tdh $@\n")
    assert validate(d, s, "trixie", tmp_path / "w", built_debs=debs)[0].rule_id == "ENG-001"
