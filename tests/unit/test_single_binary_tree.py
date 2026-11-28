import subprocess
from pathlib import Path

from menta_ci.pipeline import _single_binary_tree


def make_deb(tmp_path, name, files):
    root = tmp_path / name / "root"
    for f in files:
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text("x")
    (root / "DEBIAN").mkdir()
    (root / "DEBIAN/control").write_text(f"Package: {name}\nVersion: 1\nArchitecture: all\nMaintainer: a <a@b.c>\nDescription: d\n")
    out = tmp_path / f"{name}_1_all.deb"
    subprocess.run(["dpkg-deb", "-b", str(root), str(out)], check=True, capture_output=True)
    return out


def test_one_binary_package_is_its_own_install_tree(tmp_path):
    deb, dbg = make_deb(tmp_path, "one", ["usr/bin/tool"]), make_deb(tmp_path, "one-dbgsym", ["usr/lib/debug/x"])
    tree = _single_binary_tree([deb, dbg], tmp_path / "t")
    assert (tree / "usr/bin/tool").exists() and not (tree / "usr/lib/debug").exists()


def test_several_binary_packages_cannot_be_told_apart(tmp_path):
    a, b = make_deb(tmp_path, "a", ["usr/a"]), make_deb(tmp_path, "b", ["usr/b"])
    assert _single_binary_tree([a, b], tmp_path / "t") is None


def test_the_derived_tree_is_judged_by_what_the_deb_ships(tmp_path):
    from menta_ci.engine import validate
    deb = make_deb(tmp_path, "one", ["usr/bin/tool", "usr/share/doc/x"])
    tree = _single_binary_tree([deb], tmp_path / "t")
    deb_dir = tmp_path / "deb"
    (deb_dir).mkdir()
    (deb_dir / "control").write_text("Source: one\n\nPackage: one\nArchitecture: all\nDescription: d\n")
    (deb_dir / "changelog").write_text("one (1-1) unstable; urgency=medium\n\n  * x\n\n -- A <a@b.c>  Mon, 01 Jan 2024 00:00:00 +0000\n")
    (deb_dir / "rules").write_text("#!/usr/bin/make -f\n%:\n\tdh $@\n")
    res = validate(deb_dir, tree, "trixie", tmp_path / "w", built_debs=[deb], ground_truth_from_debs=True)
    pkg001 = [r for r in res if r.rule_id == "PKG-001"]
    assert pkg001 and all(r.status != "FAIL" for r in pkg001), [(r.rule_id, r.status, r.summary) for r in res]
