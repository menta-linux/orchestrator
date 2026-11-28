"""Real sbuild runs (unshare chroots from ~/.cache/sbuild) of tiny synthetic native packages.

Opt-in: MENTA_RUN_BUILDS=1 (each build takes 20-90 s and needs network). Skipped, never passed, otherwise.
"""
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
from menta_ci import archive  # noqa: E402
from menta_ci.build import build_chain, resolve_chain  # noqa: E402
from menta_ci.targets import load_targets  # noqa: E402

CHROOTS = Path.home() / ".cache" / "sbuild"
pytestmark = [pytest.mark.real, pytest.mark.skipif(
    not (os.environ.get("MENTA_RUN_BUILDS") and (CHROOTS / "trixie-amd64.tar.zst").exists() and (CHROOTS / "unstable-amd64.tar.zst").exists()),
    reason="set MENTA_RUN_BUILDS=1 and create ~/.cache/sbuild/{trixie,unstable}-amd64.tar.zst")]

T = load_targets()


def make_dsc(tmp: Path, name: str, build_depends: str, rules_extra: str = "", tmp_install: bool = False) -> Path:
    root = tmp / name
    src = root / f"{name}-1.0"
    (src / "debian/source").mkdir(parents=True)
    (src / "debian/control").write_text(
        f"Source: {name}\nSection: misc\nPriority: optional\nMaintainer: T <t@example.org>\nBuild-Depends: {build_depends}\n"
        f"Standards-Version: 4.7.0\nRules-Requires-Root: no\n\nPackage: {name}\nArchitecture: all\nDescription: t\n t\n")
    (src / "debian/changelog").write_text(f"{name} (1.0) unstable; urgency=low\n\n  * x\n\n -- T <t@example.org>  Mon, 01 Jan 2024 00:00:00 +0000\n")
    (src / "debian/rules").write_text(f"#!/usr/bin/make -f\n%:\n\tdh $@\n{rules_extra}")
    (src / "debian/rules").chmod(0o755)
    (src / "debian/source/format").write_text("3.0 (native)\n")
    (src / "debian/copyright").write_text("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nCopyright: x\nLicense: MIT\n")
    (src / "f.txt").write_text("x\n")
    (src / f"debian/{name}.install").write_text("f.txt usr/share/x/\n")
    if tmp_install:   # behave like a real upstream build system: install into debian/tmp, then split with dh_install
        (src / "debian/rules").write_text((src / "debian/rules").read_text() +
            "override_dh_auto_install:\n\tmkdir -p debian/tmp/usr/share/x\n\tcp f.txt debian/tmp/usr/share/x/\n")
        (src / f"debian/{name}.install").write_text("usr/share/x/\n")
    subprocess.run(["dpkg-source", "-b", src.name], cwd=root, check=True, capture_output=True)
    return next(root.glob("*.dsc"))


def test_native_success_builds_without_backports_and_is_locked_to_stable(tmp_path):
    dsc = make_dsc(tmp_path, "okpkg", "debhelper-compat (= 13)")
    out = build_chain(dsc, resolve_chain(T, "trixie"), tmp_path / "w")
    assert out.state == "BUILT" and not out.used_backports and len(out.attempts) == 1 and out.used.debs
    t = T["trixie-native"]
    snap = archive.capture(t)
    lock = archive.verify_lock(out.used.buildinfo, t, snap)
    assert lock.ok and set(lock.by_suite) <= set(t.permitted_suites) and not lock.backports
    # real negative control: nothing installed in a Stable build exists *only* in Sid
    sid = archive.capture(T["sid"])
    only_sid = [(n, v) for n, v in archive.parse_installed_build_depends(out.used.buildinfo) if not snap.suites_providing(n, v) and sid.suites_providing(n, v)]
    assert only_sid == []


def test_dependency_only_in_backports_falls_back_and_records_it(tmp_path):
    dsc = make_dsc(tmp_path, "bpopkg", "debhelper-compat (= 14)")
    out = build_chain(dsc, resolve_chain(T, "trixie"), tmp_path / "w")
    native, bpo = out.attempts[0], out.attempts[1]
    assert native.kind == "dependency" and native.fail_stage == "install-deps" and any("debhelper-compat" in u for u in native.unmet)
    assert out.state == "BUILT" and out.used_backports and bpo.kind == "built"
    t = T["trixie-backports"]
    lock = archive.verify_lock(bpo.buildinfo, t, archive.capture(t), archive.capture(t))
    # exactly the backported packages are recorded: debhelper and its same-source companion, nothing else, everything else from trixie
    assert lock.ok and sorted(n for n, _ in lock.backports) == ["debhelper", "libdebhelper-perl"]
    assert all(v.startswith("14.") and "bpo13" in v for _, v in lock.backports)
    assert lock.by_suite["trixie"] == lock.total - len(lock.backports) and set(lock.by_suite) == {"trixie", "trixie-backports"}


def test_generic_build_failure_never_tries_backports(tmp_path):
    dsc = make_dsc(tmp_path, "ccpkg", "debhelper-compat (= 13)", "override_dh_auto_build:\n\tfalse\n")
    out = build_chain(dsc, resolve_chain(T, "trixie"), tmp_path / "w")
    assert out.state == "FAIL" and len(out.attempts) == 1 and out.attempts[0].kind == "build" and not out.used_backports
    assert "no backports fallback" in out.reason


def test_dependency_missing_everywhere_is_blocked_with_both_attempts_recorded(tmp_path):
    dsc = make_dsc(tmp_path, "nodep", "debhelper-compat (= 13), no-such-package-xyz")
    out = build_chain(dsc, resolve_chain(T, "trixie"), tmp_path / "w")
    assert out.state == "BLOCKED_DEPENDENCY" and [a.kind for a in out.attempts] == ["dependency", "dependency"]
    assert all(any("no-such-package-xyz" in u for u in a.unmet) for a in out.attempts)


def test_sid_target_builds_from_unstable_only_and_stable_pools_are_not_used(tmp_path):
    dsc = make_dsc(tmp_path, "sidpkg", "debhelper-compat (= 13)")
    out = build_chain(dsc, resolve_chain(T, "sid"), tmp_path / "w")
    assert out.state == "BUILT"
    t = T["sid"]
    lock = archive.verify_lock(out.used.buildinfo, t, archive.capture(t), archive.capture(t))
    assert lock.ok and set(lock.by_suite) == {"unstable"}


def test_probe_export_contains_the_pre_split_install_tree(tmp_path):
    dsc = make_dsc(tmp_path, "expkg", "debhelper-compat (= 13)", tmp_install=True)
    out = build_chain(dsc, resolve_chain(T, "trixie"), tmp_path / "w", export=True)
    exp = out.used.export
    assert out.state == "BUILT" and exp is not None
    with tarfile.open(exp) as t:
        assert "./usr/share/x/f.txt" in t.getnames() or "usr/share/x/f.txt" in t.getnames()


def test_missing_install_tree_does_not_fail_a_good_build(tmp_path):
    """Regression from a real run: an export hook that fails (no debian/tmp) used to turn a successful build into a failure."""
    dsc = make_dsc(tmp_path, "notmp", "debhelper-compat (= 13)")
    out = build_chain(dsc, resolve_chain(T, "trixie"), tmp_path / "w", export=True)
    assert out.state == "BUILT" and out.used.export is None and out.used.debs
