"""Upgrade/purge engine against real dpkg+apt in rootless chroots. Opt-in (MENTA_RUN_CHROOTS=1 or MENTA_RUN_BUILDS=1); needs network for the trixie mirror."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from menta_ci import chroot_env, upgrade
from menta_ci.targets import load_targets

pytestmark = [pytest.mark.real, pytest.mark.skipif(not (os.environ.get("MENTA_RUN_CHROOTS") or os.environ.get("MENTA_RUN_BUILDS")),
                                                   reason="set MENTA_RUN_CHROOTS=1 (rootless chroots + network)")]
T = load_targets()["trixie-native"]
PROTO = "/usr/share/zz-proto/a.xml"


def deb(tmp, name, version, files=None, extra="", scripts=None):
    root = tmp / f"{name}-{version}"
    shutil.rmtree(root, ignore_errors=True)
    (root / "DEBIAN").mkdir(parents=True)
    (root / "DEBIAN/control").write_text(f"Package: {name}\nVersion: {version}\nArchitecture: all\nMaintainer: T <t@e.org>\nDescription: t\n{extra}")
    for f, c in (files or {}).items():
        (root / f.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (root / f.lstrip("/")).write_text(c)
    for s, body in (scripts or {}).items():
        (root / "DEBIAN" / s).write_text("#!/bin/sh\n" + body)
        (root / "DEBIAN" / s).chmod(0o755)
    out = tmp / f"{name}_{version}_all.deb"
    subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(root), str(out)], check=True, capture_output=True)
    return out


@pytest.fixture(scope="module")
def base():
    return chroot_env.base_tarball("trixie")


def run(tmp, base, old, new, **kw):
    return upgrade.upgrade_test(old, new, T, base, tmp / "w", "repro", **kw).results


def by(rs, rule):
    return next(r for r in rs if r.rule_id == rule)


def moved_case(tmp, replaces=True):
    old = [deb(tmp, "zz-dev", "1.0", {PROTO: "<protocol name='p'/>", "/usr/share/zz-dev/doc": "d"})]
    rel = "Replaces: zz-dev (<< 2.0)\nBreaks: zz-dev (<< 2.0)\n" if replaces else ""
    new = [deb(tmp, "zz-dev", "2.0", {"/usr/share/zz-dev/doc": "d"}, "Depends: zz-proto (= 2.0)\n"), deb(tmp, "zz-proto", "2.0", {PROTO: "<protocol name='p'/>"}, rel)]
    return old, new


def test_a_file_moved_to_a_new_package_with_replaces_and_breaks_upgrades_cleanly(tmp_path, base):
    old, new = moved_case(tmp_path)
    rs = run(tmp_path, base, old, new)
    assert [r.status for r in rs if r.rule_id.startswith("UPG")] == ["PASS"] * 5, [(r.rule_id, r.status, r.actual) for r in rs]
    # with the giver held, either apt refuses cleanly (Breaks) or installs consistently: both are safe, a dpkg overwrite error is not
    assert any(x in by(rs, "UPG-004").summary for x in ("refused cleanly by apt", "installed consistently"))
    assert by(rs, "UPG-003").evidence["moved"] == {PROTO: ["zz-dev", "zz-proto"]}


def test_without_replaces_dpkg_really_refuses_the_upgrade(tmp_path, base):
    """Negative control: this is the failure PKG-007 predicts statically; here dpkg itself demonstrates it."""
    old, new = moved_case(tmp_path, replaces=False)
    rs = run(tmp_path, base, old, new)
    r = by(rs, "UPG-002")
    assert r.status == "FAIL" and "trying to overwrite" in r.actual and PROTO in r.actual
    assert not any(x.rule_id in ("UPG-003", "UPG-004") for x in rs)


def test_replaces_without_breaks_installs_consistently_even_with_the_giver_held(tmp_path, base):
    old, new = moved_case(tmp_path)
    (tmp_path / "zz-proto_2.0_all.deb").unlink()
    new[1] = deb(tmp_path, "zz-proto", "2.0", {PROTO: "<protocol name='p'/>"}, "Replaces: zz-dev (<< 2.0)\n")      # no Breaks
    r = by(run(tmp_path, base, old, new), "UPG-004")
    assert r.status == "PASS" and "installed consistently" in r.summary


def test_unsatisfiable_new_dependency_fails_the_upgrade(tmp_path, base):
    old = [deb(tmp_path, "zz-a", "1.0", {"/usr/share/zz-a/f": "1"})]
    new = [deb(tmp_path, "zz-a", "2.0", {"/usr/share/zz-a/f": "1"}, "Depends: libdoesnotexist-zz (>= 1)\n")]
    r = by(run(tmp_path, base, old, new), "UPG-002")
    assert r.status == "FAIL" and "libdoesnotexist-zz" in r.evidence["apt_tail"]


def test_a_baseline_that_does_not_install_is_not_a_pass(tmp_path, base):
    old = [deb(tmp_path, "zz-a", "1.0", extra="Depends: libdoesnotexist-zz\n")]
    rs = run(tmp_path, base, old, [deb(tmp_path, "zz-a", "2.0")])
    assert rs[0].rule_id == "UPG-001" and rs[0].status == "REVIEW"


def test_purge_reinstall_clean_and_leftover_detection(tmp_path, base):
    clean = [deb(tmp_path, "zz-clean", "1.0", {"/usr/share/zz-clean/f": "1"})]
    assert upgrade.purge_reinstall_test(clean, T, base, tmp_path / "p1", "r")[0].status == "PASS"
    dirty = [deb(tmp_path, "zz-dirty", "1.0", {"/usr/share/zz-dirty/f": "1"}, scripts={"postinst": "touch /usr/share/zz-dirty/generated-at-runtime\nexit 0\n"})]
    r = upgrade.purge_reinstall_test(dirty, T, base, tmp_path / "p2", "r")[0]
    assert r.status == "FAIL" and "/usr/share/zz-dirty/generated-at-runtime" in r.evidence["unowned_files_left"]


def test_the_chroot_leaves_nothing_behind(tmp_path, base):
    old, new = moved_case(tmp_path)
    run(tmp_path, base, old, new, staged_pairs=False)
    assert not (tmp_path / "w" / "root").exists()
    assert not [l for l in open("/proc/mounts") if str(tmp_path) in l]


# ---------------- the real published Menta baseline (set MENTA_UPGRADE_OLD_DEBS / MENTA_UPGRADE_NEW_DEBS) ----------------
OLD, NEW = os.environ.get("MENTA_UPGRADE_OLD_DEBS"), os.environ.get("MENTA_UPGRADE_NEW_DEBS")
real = pytest.mark.skipif(not (OLD and NEW), reason="set MENTA_UPGRADE_OLD_DEBS (published baseline) and MENTA_UPGRADE_NEW_DEBS (candidate build)")


@real
def test_real_published_menta_baseline_upgrades_to_the_candidate(tmp_path, base):
    rs = run(tmp_path, base, sorted(Path(OLD).glob("*.deb")), sorted(Path(NEW).glob("*.deb")))
    assert [r.status for r in rs if r.rule_id.startswith("UPG")] == ["PASS"] * 5, [(r.rule_id, r.status, r.actual[:200]) for r in rs]
    moved = by(rs, "UPG-003").evidence["moved"]
    assert sorted(moved) == ["/usr/share/mate-wayland-protocols/mate-input-device-v1.xml", "/usr/share/mate-wayland-protocols/mate-output-v1.xml",
                             "/usr/share/pkgconfig/mate-wayland-protocols.pc"]
    assert {tuple(v) for v in moved.values()} == {("libmate-desktop-dev", "mate-wayland-protocols")}


@real
def test_real_candidate_without_replaces_would_break_every_existing_installation(tmp_path, base):
    """Same real packages, but the new owner's Breaks/Replaces stripped: dpkg must refuse (the bug the plan is about)."""
    new = tmp_path / "new"; new.mkdir()
    for d in Path(NEW).glob("*.deb"):
        if d.name.startswith("mate-wayland-protocols_"):
            x = tmp_path / "x"
            subprocess.run(["dpkg-deb", "-R", str(d), str(x)], check=True)
            ctl = (x / "DEBIAN/control").read_text().splitlines()
            (x / "DEBIAN/control").write_text("\n".join(l for l in ctl if not l.startswith(("Replaces:", "Breaks:"))) + "\n")
            subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(x), str(new / d.name)], check=True, capture_output=True)
        else:
            shutil.copy2(d, new / d.name)
    rs = run(tmp_path, base, sorted(Path(OLD).glob("*.deb")), sorted(new.glob("*.deb")))
    # apt (3.0 solver) upgrades the old owner alongside the new package, which MASKS the missing relations in a full upgrade ...
    assert by(rs, "UPG-002").status == "PASS"
    # ... but with the old owner held, dpkg itself refuses: this is what the relations protect against
    r = by(rs, "UPG-004")
    assert r.status == "FAIL" and "trying to overwrite" in r.actual and "libmate-desktop-dev" in r.actual


# ---------------- user settings across an upgrade (MIG-002) ----------------
def schema_deb(tmp, version, key_xml, name="zz-settings"):
    xml = f'<schemalist><schema id="org.zz.app" path="/org/zz/app/">{key_xml}</schema></schemalist>'
    return deb(tmp, name, version, {"/usr/share/glib-2.0/schemas/org.zz.app.gschema.xml": xml}, "Depends: libglib2.0-0t64\n")


KEY_INT = '<key name="size" type="i"><default>1</default><summary>s</summary></key>'
KEY_BOOL = '<key name="on" type="b"><default>false</default><summary>s</summary></key>'


def mig(tmp, base, old_keys, new_keys):
    return upgrade.settings_survival_test([schema_deb(tmp, "1.0", old_keys)], [schema_deb(tmp, "2.0", new_keys)], T, base, tmp / "m", "r")[0]


def test_user_settings_survive_a_compatible_schema_change(tmp_path, base):
    r = mig(tmp_path, base, KEY_INT + KEY_BOOL, KEY_INT + KEY_BOOL + '<key name="extra" type="s"><default>"x"</default><summary>s</summary></key>')
    assert r.status == "PASS" and r.evidence["written"] == 2


def test_a_removed_key_is_reported_not_silently_lost(tmp_path, base):
    r = mig(tmp_path, base, KEY_INT + KEY_BOOL, KEY_BOOL)
    assert r.status == "REVIEW" and r.evidence["removed"] == [{"schema": "org.zz.app", "key": "size"}] and r.evidence["survived"] == 1


def test_a_retyped_key_loses_the_users_value_and_fails(tmp_path, base):
    r = mig(tmp_path, base, KEY_INT, '<key name="size" type="s"><default>"1"</default><summary>s</summary></key>')
    assert r.status == "FAIL" and r.evidence["changed"][0]["key"] == "size"


def test_no_schemas_means_not_applicable_and_unwritable_means_review_not_pass(tmp_path, base):
    assert upgrade.settings_survival_test([deb(tmp_path, "zz-a", "1.0")], [deb(tmp_path, "zz-a", "2.0")], T, base, tmp_path / "n", "r")[0].status == "NOT_APPLICABLE"
    odd = '<key name="v" type="(ii)"><default>(1,2)</default><summary>s</summary></key>'          # a type the generator cannot vary
    assert mig(tmp_path, base, odd, odd).status == "REVIEW"
