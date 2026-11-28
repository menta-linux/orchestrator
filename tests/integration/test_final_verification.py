"""PKG-009 / PKG-010 on real .deb/.changes/.buildinfo built locally with dpkg-buildpackage from a synthetic source package."""
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci.ownership import Ownership  # noqa: E402
from menta_ci.validators import binary_rules as br  # noqa: E402


def build(tmp: Path, extra_install=None, man=False, version="2.0-1menta1", dist="trixie", no_copyright=False):
    """Quilt-format source package with a real orig tarball, built with dpkg-buildpackage -b (host)."""
    repo = synth.make_pkg_repo(tmp / "repo", changelog_version=version)
    (repo / "debian/changelog").write_text((repo / "debian/changelog").read_text().replace("unstable", dist, 1))
    (repo / "debian/zzsrc.install").write_text("hello.txt usr/share/zzsrc/\n" + (extra_install or ""))
    if man:
        (repo / "debian/zzsrc.manpages").write_text("zz.1\n")
    if no_copyright:
        (repo / "debian/copyright").unlink()
    synth.git(repo, "add", "-A")
    synth.git(repo, "commit", "-q", "-m", "x")
    tb = tmp / "zzsrc-2.0.tar.xz"
    files = {"hello.txt": "hello\nworld\n", "Makefile": "all:\n\ttrue\n"}
    if man:
        files["zz.1"] = ".TH ZZ 1\n.SH NAME\nzz \\- test\n"
    sha = synth.make_upstream_tarball(tb, files=files)
    out = tmp / "out"
    out.mkdir()
    src = out / "zzsrc-2.0"
    subprocess.run(["tar", "-xf", str(tb), "-C", str(out)], check=True)
    shutil.copy(tb, out / "zzsrc_2.0.orig.tar.xz")
    subprocess.run(["git", "-C", str(repo), "archive", "HEAD", "debian"], stdout=(out / "d.tar").open("wb"), check=True)
    subprocess.run(["tar", "-xf", str(out / "d.tar"), "-C", str(src)], check=True)
    (out / "d.tar").unlink()
    subprocess.run(["dpkg-source", "-b", "zzsrc-2.0"], cwd=out, check=True, capture_output=True)
    subprocess.run(["dpkg-buildpackage", "-b", "-uc", "-us", "-d"], cwd=src, check=True, capture_output=True,
                   env={**__import__("os").environ, "DEB_BUILD_OPTIONS": "nocheck"})
    dsc = next(out.glob("*.dsc"))
    return out, dsc, sha


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return build(tmp_path_factory.mktemp("b"))


def check(built, **kw):
    out, dsc, sha = built
    args = dict(outdir=out, dsc=dsc, expected_source_sha256=sha, expected_version="2.0-1menta1", target="trixie", distribution="trixie")
    args.update(kw)
    return br.pkg010_consistency(**args)[0]


def test_consistent_build_passes(built):
    r = check(built)
    assert r.status == "PASS" and r.evidence["packages"] == ["zzsrc"]


def test_wrong_authorized_source_digest_fails(built):
    r = check(built, expected_source_sha256="0" * 64)
    assert r.status == "FAIL" and "authorized" in r.actual


def test_wrong_candidate_version_fails(built):
    assert check(built, expected_version="9.9-1").status == "FAIL"


def test_wrong_distribution_fails(built):
    assert "Distribution" in check(built, distribution="unstable").actual


def test_tampered_deb_is_detected_by_changes_checksums(tmp_path):
    out, dsc, sha = build(tmp_path)
    deb = next(out.glob("*.deb"))
    deb.write_bytes(deb.read_bytes() + b"x")
    r = check((out, dsc, sha))
    assert r.status == "FAIL" and "differs from .changes" in r.actual


def test_missing_listed_file_fails(tmp_path):
    out, dsc, sha = build(tmp_path)
    next(out.glob("*.deb")).unlink()
    assert "missing" in check((out, dsc, sha)).actual


def test_missing_changes_or_buildinfo_fails(tmp_path):
    out, dsc, sha = build(tmp_path)
    next(out.glob("*.buildinfo")).unlink()
    assert check((out, dsc, sha)).status == "FAIL"


def test_ownership_prediction_matches_payload_including_compressed_manpages(tmp_path):
    """Regression: dh_compress renames zz.1 -> zz.1.gz; this must not read as 'missing from the .deb'."""
    out, dsc, sha = build(tmp_path, man=True)
    deb = next(out.glob("*.deb"))
    assert any(f.endswith("zz.1.gz") for f in br._deb_files(deb))
    pred = Ownership(owners={"usr/share/zzsrc/hello.txt": {"zzsrc"}, "usr/share/man/man1/zz.1": {"zzsrc"}})
    r = check((out, dsc, sha), predicted=pred)
    assert r.status == "PASS" and r.evidence["ownership_checked"]


def test_predicted_file_absent_or_in_wrong_package_fails(tmp_path):
    out, dsc, sha = build(tmp_path)
    r = check((out, dsc, sha), predicted=Ownership(owners={"usr/share/zzsrc/nonexistent": {"zzsrc"}, "usr/share/zzsrc/hello.txt": {"other"}}))
    assert r.status == "FAIL" and "absent from its .deb" in r.actual or "predicted owner" in r.actual


# ---------------- lintian ----------------
def test_lintian_hard_policy_tag_fails_and_other_errors_need_baseline(tmp_path):
    out, dsc, sha = build(tmp_path, no_copyright=True)
    changes = next(out.glob("*.changes"))
    rs = br.pkg009_lintian(changes, "trixie")
    assert any(r.status == "FAIL" and "no-copyright-file" in r.actual for r in rs)


def test_lintian_error_is_info_without_baseline_and_not_a_regression_with_an_equal_baseline(tmp_path):
    out, dsc, sha = build(tmp_path)
    changes = next(out.glob("*.changes"))
    no_base = br.pkg009_lintian(changes, "trixie")
    assert not [r for r in no_base if r.status in ("REVIEW", "FAIL") and "hard-policy" not in r.summary]          # no baseline: recorded, never a hold
    assert all(r.status in ("PASS", "INFO") for r in no_base) or any("hard-policy" in r.summary for r in no_base)
    with_base = br.pkg009_lintian(changes, "trixie", baseline_changes=changes)
    assert all(r.status in ("PASS", "INFO") for r in with_base)           # unchanged errors are not regressions


def test_lintian_policy_tags_all_exist():
    import tomllib
    from menta_ci.targets import DEFAULT_POLICY
    for tag in tomllib.loads((DEFAULT_POLICY / "lintian.toml").read_text())["fail_tags"]:
        p = subprocess.run(["lintian-explain-tags", tag], capture_output=True, text=True)
        assert "does not exist" not in p.stdout + p.stderr, tag


def test_changes_binary_list_must_match_the_debs(tmp_path):
    out, dsc, sha = build(tmp_path)
    ch = next(out.glob("*.changes"))
    ch.write_text(ch.read_text().replace("Binary: zzsrc", "Binary: zzsrc ghost-package", 1))
    r = check((out, dsc, sha))
    assert r.status == "FAIL" and "changes Binary" in r.actual and "ghost-package" in r.actual


def test_upstream_installed_precompressed_files_match_their_payload(tmp_path):
    """Predicted path already ends in .gz (upstream pre-compressed it): must still match the .deb payload, which keeps the .gz."""
    out, dsc, sha = build(tmp_path, man=True)
    pred = Ownership(owners={"usr/share/zzsrc/hello.txt": {"zzsrc"}, "usr/share/man/man1/zz.1.gz": {"zzsrc"}})
    assert check((out, dsc, sha), predicted=pred).status == "PASS"
