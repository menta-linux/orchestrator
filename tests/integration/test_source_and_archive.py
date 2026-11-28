"""Source preparation safety (tampering, hostile archives, patches) and archive/lock verification."""
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci import archive, source  # noqa: E402
from menta_ci.source import SourceError  # noqa: E402
from menta_ci.targets import load_targets  # noqa: E402

T = load_targets()


def prep(tmp, repo, tb, sha, up="2.0", target="trixie-native", **kw):
    return source.prepare(repo, tb, sha, up, T[target], tmp / "out", **kw)


# ---------------- tampered / hostile source ----------------
def test_good_source_prepares_deterministically_with_new_version(tmp_path):
    repo = synth.make_pkg_repo(tmp_path / "r")
    tb = tmp_path / "zzsrc-2.0.tar.xz"
    sha = synth.make_upstream_tarball(tb)
    p = prep(tmp_path, repo, tb, sha)
    assert p.version == "2.0-1menta1~deb13" and p.dsc and p.dsc.exists() and p.source_sha256 == sha
    assert (p.orig.name, p.orig.read_bytes()) == ("zzsrc_2.0.orig.tar.xz", tb.read_bytes())       # original bytes preserved
    assert p.packaging_commit == synth.git(repo, "rev-parse", "HEAD").strip()
    assert (p.srcdir / "debian/changelog").read_text().startswith("zzsrc (2.0-1menta1~deb13) trixie; urgency=medium")
    p2 = source.prepare(repo, tb, sha, "2.0", T["trixie-native"], tmp_path / "out2")
    assert (p2.version, p2.packaging_commit) == (p.version, p.packaging_commit)


def test_tampered_tarball_is_refused(tmp_path):
    repo = synth.make_pkg_repo(tmp_path / "r")
    tb = tmp_path / "zzsrc-2.0.tar.xz"
    sha = synth.make_upstream_tarball(tb)
    other = synth.make_upstream_tarball(tmp_path / "evil.tar.xz", files={"hello.txt": "evil\n"})
    with pytest.raises(SourceError, match="sha256 mismatch"):
        prep(tmp_path, repo, tmp_path / "evil.tar.xz", sha)
    assert other != sha


@pytest.mark.parametrize("kind", ["dotdot", "absolute", "symlink-escape", "two-tops"])
def test_hostile_archives_are_refused(tmp_path, kind):
    repo = synth.make_pkg_repo(tmp_path / "r")
    ti = tarfile.TarInfo({"dotdot": "zzsrc-2.0/../../evil", "absolute": "/tmp/evil", "symlink-escape": "zzsrc-2.0/link",
                          "two-tops": "other-top/file"}[kind])
    data = b"x"
    if kind == "symlink-escape":
        ti.type, ti.linkname, data = tarfile.SYMTYPE, "/etc/passwd", None
    else:
        ti.size = 1
    tb = tmp_path / "zzsrc-2.0.tar.xz"
    sha = synth.make_upstream_tarball(tb, extra_members=[(ti, data)])
    with pytest.raises(SourceError):
        prep(tmp_path, repo, tb, sha)
    assert not (tmp_path / "evil").exists() and not Path("/tmp/evil").exists()


def test_dirty_packaging_cannot_be_pinned(tmp_path):
    repo = synth.make_pkg_repo(tmp_path / "r")
    (repo / "debian/rules").write_text((repo / "debian/rules").read_text() + "# local edit\n")
    with pytest.raises(SourceError, match="uncommitted"):
        source.packaging_commit(repo)


def test_non_git_checkout_cannot_be_pinned(tmp_path):
    (tmp_path / "debian").mkdir()
    with pytest.raises(SourceError, match="not a git checkout"):
        source.packaging_commit(tmp_path)


# ---------------- patch gate ----------------
def patches_case(tmp, patches, files=None):
    repo = synth.make_pkg_repo(tmp / "r", patches=patches)
    tb = tmp / "zzsrc-2.0.tar.xz"
    sha = synth.make_upstream_tarball(tb, files=files)
    return prep(tmp, repo, tb, sha)


def test_clean_patch_applies_and_source_package_builds(tmp_path):
    p = patches_case(tmp_path, {"0001-x.patch": synth.PATCH_OK})
    assert [r.status for r in p.patch_results] == ["PASS"] and p.dsc is not None


def test_patch_already_in_upstream_is_a_stale_patch_report_and_no_source_package(tmp_path):
    p = patches_case(tmp_path, {"0001-x.patch": synth.PATCH_OK}, files={"hello.txt": "hello\nworld\npatched\n"})
    r = p.patch_results[0]
    assert r.status == "FAIL" and r.evidence["kind"] == "already-applied" and "stale" in r.summary and p.dsc is None


def test_patch_that_does_not_apply_is_reported_with_output(tmp_path):
    p = patches_case(tmp_path, {"0001-x.patch": synth.PATCH_OK}, files={"hello.txt": "completely\ndifferent\n"})
    r = p.patch_results[0]
    assert r.status == "FAIL" and r.evidence["kind"] == "does-not-apply" and r.evidence["patch_output"]


def test_each_patch_is_judged_in_series_order(tmp_path):
    second = synth.PATCH_OK.replace(" world\n+patched\n", " world\n+patched\n+again\n").replace("@@ -1,2 +1,3 @@", "@@ -1,2 +1,4 @@")
    p = patches_case(tmp_path, {"0001-a.patch": synth.PATCH_OK, "0002-b.patch": "--- a/hello.txt\n+++ b/hello.txt\n@@ -1,3 +1,4 @@\n hello\n world\n patched\n+again\n"})
    assert [r.status for r in p.patch_results] == ["PASS", "PASS"]


def test_no_patch_series_is_not_applicable_not_pass(tmp_path):
    p = patches_case(tmp_path, None)
    assert p.patch_results[0].status == "NOT_APPLICABLE"


# ---------------- signed archive metadata ----------------
def _online():
    """The mirror is reachable AND the local debian-archive-keyring knows the trixie signing keys (Ubuntu 24.04's predates them)."""
    try:
        raw = urllib.request.urlopen("http://deb.debian.org/debian/dists/trixie/InRelease", timeout=10).read()
        archive.verify_inrelease(raw, T["trixie-native"].keyring)
        return True
    except Exception:
        return False


online = pytest.mark.skipif(not _online(), reason="Debian mirror unreachable, or this host's debian-archive-keyring cannot verify trixie")


@online
def test_inrelease_signature_is_verified_and_tampering_detected():
    t = T["trixie-native"]
    raw = archive._get(f"{t.mirror}/dists/trixie/InRelease")
    assert b"Suite: stable" in archive.verify_inrelease(raw, t.keyring)
    tampered = raw.replace(b"Codename: trixie", b"Codename: trixiX", 1)
    assert tampered != raw
    with pytest.raises(archive.ArchiveError, match="verification failed"):
        archive.verify_inrelease(tampered, t.keyring)
    with pytest.raises(archive.ArchiveError):
        archive.verify_inrelease(raw, "/usr/share/keyrings/debian-role-keys.pgp")   # wrong keyring


def test_capture_refuses_forbidden_suites_for_stable_targets():
    with pytest.raises(archive.ArchiveError, match="forbidden"):
        archive.capture(T["trixie-native"], suites=("trixie", "unstable"))


def fake_snap(**suites):
    s = {}
    for suite, pkgs in suites.items():
        ss = archive.SuiteSnapshot(suite, "x", "", "", {})
        for (n, v) in pkgs:
            ss.index.setdefault((n, "amd64"), set()).add(v)
        s[suite] = ss
    return archive.ArchiveSnapshot("t", s)


def write_buildinfo(p, deps):
    p.write_text("Format: 1.0\nSource: x\nInstalled-Build-Depends:\n " + ",\n ".join(f"{n} (= {v})" for n, v in deps) + "\n")
    return p


def test_lock_accepts_only_permitted_suites_and_records_backports(tmp_path):
    t = T["trixie-backports"]
    snap = fake_snap(trixie=[("libc6", "2.41-1"), ("make", "4.4-1")], **{"trixie-backports": [("debhelper", "14.1~bpo13+1")]})
    bi = write_buildinfo(tmp_path / "a.buildinfo", [("libc6", "2.41-1"), ("make", "4.4-1"), ("debhelper", "14.1~bpo13+1")])
    r = archive.verify_lock(bi, t, snap)
    assert r.ok and r.backports == [("debhelper", "14.1~bpo13+1")] and r.by_suite == {"trixie": 2, "trixie-backports": 1}


def test_lock_flags_sid_contamination_and_unknown_packages(tmp_path):
    t = T["trixie-native"]
    snap = fake_snap(trixie=[("libc6", "2.41-1")])
    sid = fake_snap(unstable=[("libc6", "2.99-1")])
    bi = write_buildinfo(tmp_path / "a.buildinfo", [("libc6", "2.41-1"), ("libc6-dev", "2.99-1"), ("zzz", "1")])
    r = archive.verify_lock(bi, t, snap, forbidden=sid)
    assert not r.ok and r.unknown == [("libc6-dev", "2.99-1"), ("zzz", "1")] and r.forbidden == []
    bi2 = write_buildinfo(tmp_path / "b.buildinfo", [("libc6", "2.99-1")])
    r2 = archive.verify_lock(bi2, t, snap, forbidden=sid)
    assert not r2.ok and r2.forbidden == [("libc6", "2.99-1", ["unstable"])]


def test_lock_tolerates_an_archive_push_during_the_build(tmp_path):
    t = T["trixie-native"]
    before, after = fake_snap(trixie=[("libc6", "2.41-1")]), fake_snap(trixie=[("libc6", "2.41-2")])
    bi = write_buildinfo(tmp_path / "a.buildinfo", [("libc6", "2.41-1")])
    assert not archive.verify_lock(bi, t, after).ok
    assert archive.verify_lock(bi, t, before, after).ok


@online
def test_real_snapshot_distinguishes_trixie_from_sid_versions():
    """Real signed indices: a package whose version differs between trixie and unstable is attributed to the right suite."""
    trixie = archive.capture(T["trixie-native"], suites=("trixie",))
    sid = archive.capture(T["sid"], suites=("unstable",))
    diff = [(n, a, next(iter(v))) for (n, a), v in trixie.suites["trixie"].index.items()
            if a == "amd64" and (n, a) in sid.suites["unstable"].index and v.isdisjoint(sid.suites["unstable"].index[(n, a)])][:1]
    assert diff, "expected at least one package versioned differently in trixie and unstable"
    name, arch, tv = diff[0]
    assert trixie.suites_providing(name, tv) == ["trixie"] and sid.suites_providing(name, tv) == []


# ---------------- changelog handling and worktree snapshots ----------------
def test_changelog_entry_for_the_same_upstream_is_retargeted_not_duplicated(tmp_path):
    repo = synth.make_pkg_repo(tmp_path / "r", changelog_version="2.0-1menta1")
    tb = tmp_path / "zzsrc-2.0.tar.xz"
    sha = synth.make_upstream_tarball(tb)
    sid = source.prepare(repo, tb, sha, "2.0", T["sid"], tmp_path / "sid")
    assert sid.version == "2.0-1menta1" and (sid.srcdir / "debian/changelog").read_text().count("zzsrc (") == 1
    trixie = source.prepare(repo, tb, sha, "2.0", T["trixie-native"], tmp_path / "tx")
    cl = (trixie.srcdir / "debian/changelog").read_text()
    assert trixie.version == "2.0-1menta1~deb13" and cl.count("zzsrc (") == 1 and cl.startswith("zzsrc (2.0-1menta1~deb13) trixie;")
    assert "  * x" in cl                                                                  # the maintainer's entry body is preserved


def test_worktree_snapshot_pins_uncommitted_edits_without_touching_the_repo(tmp_path):
    repo = synth.make_pkg_repo(tmp_path / "r")
    (repo / "debian/rules").write_text((repo / "debian/rules").read_text() + "# uncommitted edit\n")
    before = synth.git(repo, "status", "--porcelain")
    with pytest.raises(SourceError, match="uncommitted"):
        source.packaging_commit(repo)
    a = source.worktree_snapshot(repo, tmp_path / "s1")
    b = source.worktree_snapshot(repo, tmp_path / "s2")
    assert source.packaging_commit(a) == source.packaging_commit(b)                   # deterministic
    assert "uncommitted edit" in (a / "debian/rules").read_text()
    assert synth.git(repo, "status", "--porcelain") == before and synth.git(repo, "rev-list", "--count", "HEAD").strip() == "1"


@pytest.mark.parametrize("name", ["v2.0", "download", "zzsrc-2.0.tar.xz", "weird.name.bin"])
def test_the_downloaded_file_name_does_not_matter_only_its_content(tmp_path, name):
    """Regression from a real run: a tag-based watch made uscan save the asset as 'v1.29.3'."""
    repo = synth.make_pkg_repo(tmp_path / "r")
    tb = tmp_path / name
    sha = synth.make_upstream_tarball(tb)
    p = source.prepare(repo, tb, sha, "2.0", T["trixie-native"], tmp_path / "o")
    assert p.orig.name == "zzsrc_2.0.orig.tar.xz" and p.dsc is not None


def test_a_file_that_is_not_a_compressed_tar_is_refused(tmp_path):
    repo = synth.make_pkg_repo(tmp_path / "r")
    tb = tmp_path / "x.tar.xz"
    tb.write_bytes(b"<html>rate limited</html>")                      # e.g. an error page saved under the expected name
    import hashlib
    with pytest.raises(SourceError, match="not a recognized compressed tar"):
        source.prepare(repo, tb, hashlib.sha256(tb.read_bytes()).hexdigest(), "2.0", T["trixie-native"], tmp_path / "o")


def test_regression_ci_changelog_entry_is_dated_by_the_packaging_commit_not_the_previous_entry(tmp_path):
    """Real defect #2: the CI entry reused the previous entry's date and lintian reported latest-changelog-entry-without-new-date."""
    import subprocess
    repo = synth.make_pkg_repo(tmp_path / "r")                     # changelog says 2024-01-01, packaged 1.0-1menta1
    tb = tmp_path / "zzsrc-2.0.tar.xz"
    sha = synth.make_upstream_tarball(tb)
    env = {"GIT_COMMITTER_DATE": "Tue, 01 Dec 2026 10:00:00 +0000", "GIT_AUTHOR_DATE": "Tue, 01 Dec 2026 10:00:00 +0000"}
    import os
    (repo / "debian/rules").write_text((repo / "debian/rules").read_text() + "# change\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=T", "-c", "user.email=t@e.org", "commit", "-q", "-m", "x"], check=True, env={**os.environ, **env})
    p = source.prepare(repo, tb, sha, "2.0", T["trixie-native"], tmp_path / "o")
    cl = (p.srcdir / "debian/changelog").read_text()
    commit_date = synth.git(repo, "show", "-s", "--format=%cD", "HEAD").strip()
    assert commit_date.endswith("2026 10:00:00 +0000") and f"  {commit_date}\n" in cl.split("\n\n")[2] + "\n"        # new entry carries the commit's date
    assert "Mon, 01 Jan 2024 00:00:00 +0000" in cl and cl.index("2026 10:00:00") < cl.index("Jan 2024")           # previous entry keeps its own, older date


def test_regression_in_batch_binaries_for_the_solver_have_concrete_architectures():
    """Real defect #8: 'Architecture: any' in a modelled Packages stanza made every in-batch binary invisible to dose (sid hid it)."""
    from debian.deb822 import Deb822
    from menta_ci import dose, graph
    n = graph.SourceNode("s", "pkg-s", "1.0", stanza=Deb822({"Source": "s"}))
    n.binaries = {"s-lib": {"arch": "any", "provides": set(), "depends": "", "stanza": Deb822({"Package": "s-lib", "Architecture": "any", "Depends": "libx [linux-any], ${misc:Depends}"})},
                  "s-doc": {"arch": "all", "provides": set(), "depends": "", "stanza": Deb822({"Package": "s-doc", "Architecture": "all"})},
                  "s-arm": {"arch": "arm64", "provides": set(), "depends": "", "stanza": Deb822({"Package": "s-arm", "Architecture": "arm64"})}}
    paras = {p["Package"]: p for p in Deb822.iter_paragraphs(dose.in_batch_packages_text([n], "amd64"), use_apt_pkg=False)}
    assert paras["s-lib"]["Architecture"] == "amd64" and paras["s-doc"]["Architecture"] == "all" and "s-arm" not in paras
    assert paras["s-lib"]["Depends"] == "libx"                                   # restriction evaluated, substvar dropped


def test_a_mirror_serving_an_index_that_does_not_match_its_release_is_retried_then_reported(monkeypatch):
    calls = []

    def flaky(target, suite, arch, with_index=True):
        calls.append(1)
        if len(calls) < 3:
            raise archive.ArchiveError(f"{suite}/main/binary-amd64/Packages.xz: SHA256 differs from the signed Release")
        return "snapshot"
    monkeypatch.setattr(archive, "_fetch_suite_once", flaky)
    waits = []
    assert archive.fetch_suite(T["trixie-native"], "trixie", "amd64", sleep=waits.append) == "snapshot" and waits == [5, 20]

    def always(target, suite, arch, with_index=True):
        raise archive.ArchiveError("x: SHA256 differs from the signed Release")
    monkeypatch.setattr(archive, "_fetch_suite_once", always)
    with pytest.raises(archive.ArchiveError, match="SHA256 differs"):
        archive.fetch_suite(T["trixie-native"], "trixie", "amd64", sleep=lambda s: None)
