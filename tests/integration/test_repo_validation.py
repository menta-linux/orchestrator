"""REPO-001..003 on real .deb files built from synthetic payloads against a synthetic archive (real dose runs)."""
import subprocess
from pathlib import Path

from menta_ci import repo_validation as rv
from menta_ci.targets import load_targets

T = load_targets()["trixie-native"]


def deb(tmp, name, version="1.0", depends="", files=None, extra=""):
    root = tmp / f"{name}-{version}"
    (root / "DEBIAN").mkdir(parents=True)
    (root / "DEBIAN/control").write_text(f"Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: T <t@e.org>\nDescription: t\n" +
                                         (f"Depends: {depends}\n" if depends else "") + extra)
    for f, c in (files or {}).items():
        (root / f.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (root / f.lstrip("/")).write_text(c)
    out = tmp / f"{name}_{version}_amd64.deb"
    subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(root), str(out)], check=True, capture_output=True)
    return out


def archive_index(tmp, text="Package: libc6\nVersion: 2\nArchitecture: amd64\n\nPackage: libfoo1\nVersion: 1\nArchitecture: amd64\n\n"):
    f = tmp / "Packages.archive"
    f.write_text(text)
    return [f]


def by(rs, rule):
    return next(r for r in rs if r.rule_id == rule)


def test_consistent_set_passes_everything(tmp_path):
    debs = [deb(tmp_path, "a", depends="libfoo1, b (= 1.0)", files={"/usr/share/a/x": "1"}), deb(tmp_path, "b", files={"/usr/share/b/y": "2"})]
    rs = rv.validate_set(debs, T, None, "r", index_files=archive_index(tmp_path))
    assert [r.status for r in rs] == ["PASS", "PASS", "PASS"]


def test_package_that_cannot_be_installed_with_the_set_fails(tmp_path):
    debs = [deb(tmp_path, "a", depends="libmissing (>= 3)"), deb(tmp_path, "b")]
    r = by(rv.validate_set(debs, T, None, "r", index_files=archive_index(tmp_path)), "REPO-001")
    assert r.status == "FAIL" and "a" in r.evidence["uninstallable"] and "b" not in r.evidence["uninstallable"]


def test_exact_version_dependency_on_a_stale_sibling_fails(tmp_path):
    debs = [deb(tmp_path, "a", depends="b (= 1.0)"), deb(tmp_path, "b", version="2.0")]            # a was not rebuilt against the new b
    assert by(rv.validate_set(debs, T, None, "r", index_files=archive_index(tmp_path)), "REPO-001").status == "FAIL"


def test_file_shared_between_packages_needs_a_declared_relationship(tmp_path):
    shared = {"/usr/share/zz/protocol.xml": "<protocol/>"}
    bad = [deb(tmp_path / "1", "old", files=shared) if (tmp_path / "1").mkdir() is None else None, deb(tmp_path / "2", "new", files=shared) if (tmp_path / "2").mkdir() is None else None]
    r = by(rv.validate_set(bad, T, None, "r", index_files=archive_index(tmp_path)), "REPO-003")
    assert r.status == "FAIL" and r.evidence["files"][0][0] == "usr/share/zz/protocol.xml"
    (tmp_path / "3").mkdir(); (tmp_path / "4").mkdir()
    ok = [deb(tmp_path / "3", "old", files=shared), deb(tmp_path / "4", "new", files=shared, extra="Replaces: old (<< 2)\nBreaks: old (<< 2)\n")]
    assert by(rv.validate_set(ok, T, None, "r", index_files=archive_index(tmp_path)), "REPO-003").status == "PASS"


def test_two_files_with_the_same_package_identity_are_a_duplicate_failure(tmp_path):
    (tmp_path / "x").mkdir(); (tmp_path / "y").mkdir()
    debs = [deb(tmp_path / "x", "a", files={"/usr/share/a": "1"}), deb(tmp_path / "y", "a", files={"/usr/share/a": "DIFFERENT"})]
    assert by(rv.validate_set(debs, T, None, "r", index_files=archive_index(tmp_path)), "REPO-002").status == "FAIL"
