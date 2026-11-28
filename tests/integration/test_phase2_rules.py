"""PKG-002/003/005/007/008, ABI-001/002, SCH-001, MIG-001 on synthetic-but-real artifacts (compiled libs, real schemas)."""
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci import dconf_migration  # noqa: E402
from menta_ci.engine import Baseline, validate  # noqa: E402
from menta_ci.results import verdict  # noqa: E402


def by(rs, rule):
    return [r for r in rs if r.rule_id == rule]


def lib_case(tmp, name="c", **stage_kw):
    d = synth.make_lib_debian(tmp / f"{name}-deb")
    s = synth.make_lib_stage(tmp / f"{name}-stage", **stage_kw)
    return d, s


# ---------------- PKG-002 / 003 / 005 ----------------
def test_clean_library_passes_all_structural_rules(tmp_path):
    d, s = lib_case(tmp_path)
    rs = validate(d, s, "trixie", tmp_path / "w")
    assert verdict(rs) == "PASS", [(r.rule_id, r.status, r.actual) for r in rs if r.status != "PASS"]
    assert by(rs, "PKG-002")[0].status == "PASS" and by(rs, "PKG-003")[0].status == "PASS"


def test_dev_package_without_runtime_dependency_fails_pkg002(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s")
    d = synth.make_lib_debian(tmp_path / "d", dev_depends="")
    r = by(validate(d, s, "trixie", tmp_path / "w"), "PKG-002")[0]
    assert r.status == "FAIL" and "does not Depend" in r.actual


def test_runtime_package_name_not_derived_from_soname_is_review(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s")
    d = synth.make_lib_debian(tmp_path / "d")
    for f in list(d.glob("libzzq1.*")):
        f.rename(d / f.name.replace("libzzq1", "zq-runtime"))
    ctl = (d / "control").read_text().replace("libzzq1", "zq-runtime")
    (d / "control").write_text(ctl)
    r = by(validate(d, s, "trixie", tmp_path / "w"), "PKG-002")[0]
    assert r.status == "REVIEW" and "SONAME-derived" in r.actual


def test_private_plugin_in_subdirectory_is_not_public(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s", dev_link=False, header=False, pc=False)
    plug = s / synth.MULTIARCH / "zzq-plugins"
    plug.mkdir()
    shutil.copy(s / synth.MULTIARCH / "libzzq.so.1.0.0", plug / "libplug.so")
    d = synth.make_debian(tmp_path / "d", {"libzzq1": {"arch": "any"}}, {"libzzq1": ["usr/lib/"]})
    rs = validate(d, s, "trixie", tmp_path / "w")
    assert any(r.rule_id == "PKG-002" and r.status == "INFO" and "private" in r.summary for r in rs)


def test_pkgconfig_pointing_at_missing_header_dir_fails_pkg003(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s", header=False)
    d = synth.make_lib_debian(tmp_path / "d")
    (d / "libzzq-dev.install").write_text("usr/lib/*/lib*.so\nusr/lib/*/pkgconfig/\n")
    r = by(validate(d, s, "trixie", tmp_path / "w"), "PKG-003")[0]
    assert r.status == "FAIL" and "does not exist" in r.actual


def test_pkgconfig_owner_not_related_to_header_owner_fails(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s")
    pk = {"libzzq1": {"arch": "any"}, "libzzq-dev": {"arch": "any"}, "zz-pc": {"arch": "any"}}
    ins = {"libzzq1": ["usr/lib/*/lib*.so.*"], "libzzq-dev": ["usr/include/", "usr/lib/*/lib*.so"], "zz-pc": ["usr/lib/*/pkgconfig/"]}
    d = synth.make_debian(tmp_path / "d", pk, ins)
    (d / "control").write_text((d / "control").read_text().replace("Package: libzzq-dev\nArchitecture: any\n",
                                                                    "Package: libzzq-dev\nArchitecture: any\nDepends: libzzq1\n"))
    r = by(validate(d, s, "trixie", tmp_path / "w"), "PKG-003")[0]
    assert r.status == "FAIL" and "neither includes them nor depends on them" in r.actual


def test_empty_package_fails_pkg005(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s")
    d = synth.make_lib_debian(tmp_path / "d", extra_ctl="\nPackage: zz-empty\nArchitecture: any\nDescription: t\n t\n")
    rs = by(validate(d, s, "trixie", tmp_path / "w"), "PKG-005")
    assert any(r.status == "FAIL" and "empty" in r.summary for r in rs)


def test_arch_restricted_package_not_applicable_on_other_arch(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s")
    d = synth.make_lib_debian(tmp_path / "d", extra_ctl="\nPackage: zz-arm\nArchitecture: arm64\nDescription: t\n t\n")
    rs = by(validate(d, s, "trixie", tmp_path / "w"), "PKG-005")
    assert any(r.status == "NOT_APPLICABLE" and "arm64" in r.summary for r in rs)


def test_arch_all_package_with_elf_fails_pkg005(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s")
    d = synth.make_lib_debian(tmp_path / "d")
    (d / "control").write_text((d / "control").read_text().replace("Package: libzzq1\nArchitecture: any", "Package: libzzq1\nArchitecture: all"))
    assert any(r.status == "FAIL" and "ELF" in r.summary for r in by(validate(d, s, "trixie", tmp_path / "w"), "PKG-005"))


# ---------------- ABI-001 ----------------
def abi(tmp, base_kw, cand_kw):
    bd, bs = lib_case(tmp, "base", **base_kw)
    cd, cs = lib_case(tmp, "cand", **cand_kw)
    return by(validate(cd, cs, "trixie", tmp / "w", baseline=Baseline(bd, bs)), "ABI-001")


def test_added_symbol_is_compatible(tmp_path):
    r = abi(tmp_path, dict(funcs=("zq_a",)), dict(funcs=("zq_a", "zq_b")))[0]
    assert r.status == "PASS" and "compatible" in r.summary


def test_removed_symbol_same_soname_fails(tmp_path):
    r = abi(tmp_path, dict(funcs=("zq_a", "zq_b")), dict(funcs=("zq_a",)))[0]
    assert r.status == "FAIL" and "unchanged SONAME" in r.summary


def test_changed_signature_same_soname_fails(tmp_path):
    r = abi(tmp_path, dict(funcs=("zq_a",)), dict(funcs=("zq_a",), sig="long {f}(int x)"))[0]
    assert r.status == "FAIL"


def test_missing_debug_info_is_review_not_pass(tmp_path):
    r = abi(tmp_path, dict(funcs=("zq_a",)), dict(funcs=("zq_a", "zq_b"), debug=False))[0]
    assert r.status == "REVIEW" and "incomplete" in r.summary


def test_soname_bump_is_review_transition(tmp_path):
    rs = abi(tmp_path, dict(funcs=("zq_a",)), dict(funcs=("zq_a",), soname="libzzq.so.2"))
    assert {r.status for r in rs} == {"REVIEW", "INFO"} and any("transition" in r.summary for r in rs)


def test_identical_binary_passes(tmp_path):
    assert abi(tmp_path, dict(funcs=("zq_a",)), dict(funcs=("zq_a",)))[0].status == "PASS"


# ---------------- ABI-002 (symbols) ----------------
SYMS = "libzzq.so.1 libzzq1 #MINVER#\n zq_a@Base 1.0\n"


def test_symbols_file_matching_library_passes_and_missing_symbol_fails(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s", funcs=("zq_a", "zq_b"))
    d = synth.make_lib_debian(tmp_path / "d", symbols=SYMS)
    (d / "rules").write_text("#!/usr/bin/make -f\nexport DPKG_GENSYMBOLS_CHECK_LEVEL = 4\n%:\n\tdh $@\n")
    r = by(validate(d, s, "trixie", tmp_path / "w"), "ABI-002")[0]
    assert r.status == "FAIL" and "zq_b" in r.evidence["diff"] and r.evidence["check_level"] == "4"
    d2 = synth.make_lib_debian(tmp_path / "d2", symbols=SYMS + " zq_b@Base 1.1\n")
    (d2 / "rules").write_text((d / "rules").read_text())
    assert by(validate(d2, s, "trixie", tmp_path / "w2"), "ABI-002")[0].status == "PASS"


# ---------------- PKG-007 / PKG-008 ----------------
def test_file_moved_between_packages_requires_replaces_then_breaks(tmp_path):
    s = synth.make_lib_stage(tmp_path / "s")
    base = synth.make_lib_debian(tmp_path / "b")
    # candidate: headers move out of -dev into a new package
    pk = {**synth.LIB_PKGS, "libzzq-headers": {"arch": "any"}}
    ins = {**synth.LIB_INSTALLS, "libzzq-dev": ["usr/lib/*/lib*.so", "usr/lib/*/pkgconfig/"], "libzzq-headers": ["usr/include/"]}

    def cand(name, extra):
        d = synth.make_debian(tmp_path / name, pk, ins)
        ctl = (d / "control").read_text().replace("Package: libzzq-dev\nArchitecture: any\n",
                                                  "Package: libzzq-dev\nArchitecture: any\nDepends: libzzq1, libzzq-headers\n")
        ctl = ctl.replace("Package: libzzq-headers\nArchitecture: any\n", f"Package: libzzq-headers\nArchitecture: any\n{extra}")
        (d / "control").write_text(ctl)
        return d

    run = lambda d, n: by(validate(d, s, "trixie", tmp_path / n, baseline=Baseline(base, s)), "PKG-007")
    assert run(cand("c1", ""), "w1")[0].status == "FAIL"
    assert run(cand("c2", "Replaces: libzzq-dev (<< 2)\n"), "w2")[0].status == "REVIEW"
    assert run(cand("c3", "Replaces: libzzq-dev (<< 2)\nBreaks: libzzq-dev (<< 2)\n"), "w3")[0].status == "PASS"


def test_new_pkgconfig_module_in_brand_new_package_is_review_but_new_header_is_not(tmp_path):
    bd, bs = lib_case(tmp_path, "base")
    cd, cs = lib_case(tmp_path, "cand")
    (cs / "usr/include/zzq/another.h").write_text("int x;\n")                      # new header: no new package needed
    rs = validate(cd, cs, "trixie", tmp_path / "w", baseline=Baseline(bd, bs))
    assert by(rs, "PKG-008")[0].status == "PASS"
    # a brand-new module owned by a brand-new package
    (cs / synth.MULTIARCH / "pkgconfig/other-thing.pc").write_text("Name: other-thing\nDescription: d\nVersion: 1\n")
    pk = {**synth.LIB_PKGS, "other-thing-dev": {"arch": "any"}}
    ins = {**synth.LIB_INSTALLS, "libzzq-dev": ["usr/include/", "usr/lib/*/lib*.so", "usr/lib/*/pkgconfig/zzq.pc"],
           "other-thing-dev": ["usr/lib/*/pkgconfig/other-thing.pc"]}
    d = synth.make_debian(tmp_path / "cd2", pk, ins)
    (d / "control").write_text((d / "control").read_text().replace("Package: libzzq-dev\nArchitecture: any\n",
                                                                    "Package: libzzq-dev\nArchitecture: any\nDepends: libzzq1\n"))
    r = by(validate(d, cs, "trixie", tmp_path / "w2", baseline=Baseline(bd, bs)), "PKG-008")[0]
    assert r.status == "REVIEW" and "other-thing" in r.summary


# ---------------- SCH-001 ----------------
SCHEMA = """<schemalist><schema id="org.zz.app" path="/org/zz/app/">
{keys}
</schema></schemalist>"""
KEY_INT = '<key name="size" type="i"><default>{d}</default>{r}<summary>s</summary></key>'


def schema_case(tmp, name, keys, override=None):
    d = synth.make_debian(tmp / f"{name}-d", {"zz-data": {"arch": "all"}}, {"zz-data": ["usr/"]})
    s = tmp / f"{name}-s" / "usr/share/glib-2.0/schemas"
    s.mkdir(parents=True)
    (s / "org.zz.app.gschema.xml").write_text(SCHEMA.format(keys=keys))
    if override:
        (s / "90_zz.gschema.override").write_text(override)
    return d, s.parents[3]


def sch(tmp, base, cand):
    bd, bs = schema_case(tmp, "b", base)
    cd, cs = schema_case(tmp, "c", cand if isinstance(cand, str) else cand[0], None if isinstance(cand, str) else cand[1])
    return by(validate(cd, cs, "trixie", tmp / "w", baseline=Baseline(bd, bs)), "SCH-001")[0]


def test_schema_additive_key_passes_and_formatting_is_ignored(tmp_path):
    base = KEY_INT.format(d=1, r="")
    cand = "  " + KEY_INT.format(d=1, r="").replace("<summary>s</summary>", "<summary>reworded</summary>") + \
           '\n<key name="extra" type="b"><default>true</default><summary>x</summary></key>'
    r = sch(tmp_path, base, cand)
    assert r.status == "PASS" and r.evidence["added"] == ["org.zz.app::extra"]


def test_schema_default_change_is_info(tmp_path):
    assert sch(tmp_path, KEY_INT.format(d=1, r=""), KEY_INT.format(d=2, r="")).status == "INFO"


@pytest.mark.parametrize("cand,why", [
    ('<key name="size" type="s"><default>"1"</default><summary>s</summary></key>', "type"),
    ('<key name="other" type="i"><default>1</default><summary>s</summary></key>', "removed"),
    (KEY_INT.format(d=5, r='<range min="0" max="10"/>'), None),   # base unconstrained -> range kind change
])
def test_schema_incompatible_changes_need_review(tmp_path, cand, why):
    r = sch(tmp_path, KEY_INT.format(d=5, r=""), cand)
    assert r.status == "REVIEW"


def test_schema_range_narrowing_needs_review_and_widening_passes(tmp_path):
    wide, narrow = KEY_INT.format(d=5, r='<range min="0" max="100"/>'), KEY_INT.format(d=5, r='<range min="0" max="10"/>')
    assert sch(tmp_path / "a", wide, narrow).status == "REVIEW"
    assert sch(tmp_path / "b", narrow, wide).status == "PASS"


def test_invalid_override_blocks(tmp_path):
    r = sch(tmp_path, KEY_INT.format(d=1, r=""), (KEY_INT.format(d=1, r=""), "[org.zz.app]\nsize='not an int'\n"))
    assert r.status == "FAIL" and "strict" in r.summary


def test_enum_value_removed_needs_review(tmp_path):
    enum = '<enum id="org.zz.E">{v}</enum>'
    def fmt(vals):
        return {"keys": '<key name="mode" enum="org.zz.E"><default>\'aa\'</default><summary>s</summary></key>', "enum": enum.format(v=vals)}
    def mk(tmp, vals, name):
        d = synth.make_debian(tmp / f"{name}-d", {"zz-data": {"arch": "all"}}, {"zz-data": ["usr/"]})
        s = tmp / f"{name}-s" / "usr/share/glib-2.0/schemas"; s.mkdir(parents=True)
        (s / "x.gschema.xml").write_text(f'<schemalist>{enum.format(v=vals)}<schema id="org.zz.app" path="/org/zz/app/">{fmt(vals)["keys"]}</schema></schemalist>')
        return d, s.parents[3]
    A = '<value nick="aa" value="0"/><value nick="bb" value="1"/>'
    Bv = '<value nick="aa" value="0"/>'
    bd, bs = mk(tmp_path, A, "b"); cd, cs = mk(tmp_path, Bv, "c")
    r = by(validate(cd, cs, "trixie", tmp_path / "w", baseline=Baseline(bd, bs)), "SCH-001")[0]
    assert r.status == "REVIEW" and "allowed values removed" in str(r.evidence["narrowed"])


# ---------------- MIG-001 (isolated dconf) ----------------
def write_fx(tmp, script_body, expect):
    sh = tmp / "migrate.sh"
    sh.write_text("#!/bin/sh\n" + script_body)
    sh.chmod(0o755)
    fx = tmp / "fx.json"
    import json
    fx.write_text(json.dumps({"initial": {"/org/zz/app/old-size": "7"}, "command": ["./migrate.sh"], "expect": expect}))
    return fx


GOOD = 'v=$(dconf read /org/zz/app/old-size); if [ -n "$v" ]; then dconf write /org/zz/app/size "$v"; dconf reset /org/zz/app/old-size; fi\n'


def test_migration_correct_and_idempotent_passes(tmp_path):
    r = dconf_migration.run_fixture(write_fx(tmp_path, GOOD, {"/org/zz/app/size": "7", "/org/zz/app/old-size": ""}), None, "trixie")
    assert r.status == "PASS", r.actual


def test_migration_wrong_result_fails(tmp_path):
    r = dconf_migration.run_fixture(write_fx(tmp_path, "dconf write /org/zz/app/size 99\n", {"/org/zz/app/size": "7"}), None, "trixie")
    assert r.status == "FAIL" and "differ" in r.summary


def test_non_idempotent_migration_fails(tmp_path):
    body = 'n=$(dconf read /org/zz/app/counter); n=${n:-0}; dconf write /org/zz/app/counter $((n+1))\n'
    r = dconf_migration.run_fixture(write_fx(tmp_path, body, {"/org/zz/app/counter": "1"}), None, "trixie")
    assert r.status == "FAIL" and "idempotent" in r.summary


def test_migration_never_touches_host_settings(tmp_path):
    import subprocess
    before = subprocess.run(["dconf", "dump", "/"], capture_output=True, text=True).stdout
    dconf_migration.run_fixture(write_fx(tmp_path, GOOD, {"/org/zz/app/size": "7"}), None, "trixie")
    assert subprocess.run(["dconf", "dump", "/"], capture_output=True, text=True).stdout == before


def test_unversioned_soname_module_in_libdir_is_not_a_public_library(tmp_path):
    """An in-process panel applet / loadable module (SONAME libplug.so, no ABI version) is not a linkable library: PKG-002 must not demand a runtime package."""
    import subprocess
    s = synth.make_lib_stage(tmp_path / "s", dev_link=False, header=False, pc=False)
    (tmp_path / "p.c").write_text("int plug(void){return 1;}\n")
    subprocess.run(["gcc", "-shared", "-fPIC", "-Wl,-soname,libplug.so", "-o", str(s / synth.MULTIARCH / "libplug.so"), str(tmp_path / "p.c")], check=True)
    d = synth.make_debian(tmp_path / "d", {"libzzq1": {"arch": "any"}}, {"libzzq1": ["usr/lib/"]})
    rs = [r for r in validate(d, s, "trixie", tmp_path / "w") if r.rule_id == "PKG-002" and "libplug.so" in r.summary]
    assert rs and all(r.status == "INFO" for r in rs), [(r.status, r.summary) for r in rs]
