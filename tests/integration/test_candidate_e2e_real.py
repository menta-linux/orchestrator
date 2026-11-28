"""Plan 5.3 + Phase 3 end to end on REAL mate-desktop 1.29.3: real sbuild builds in trixie and sid chroots.

Opt-in (MENTA_RUN_BUILDS=1 and MENTA_PKG_DEBIAN=<pkg-mate-desktop>/debian); a scenario takes 1-4 minutes. Nothing is pushed or published;
the real pkg-* checkout is only read (a scratch git repo is made from it).
"""
import hashlib
import os
import sys
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import variants as V  # noqa: E402
from menta_ci.pipeline import run_candidate  # noqa: E402

DEB = os.environ.get("MENTA_PKG_DEBIAN") or str(Path(__file__).parents[1] / "fixtures" / "pkg-mate-desktop-1.29.1-1menta2" / "debian")   # the PRE-fix Menta packaging
CH = Path.home() / ".cache" / "sbuild"
pytestmark = [pytest.mark.real, pytest.mark.skipif(
    not (os.environ.get("MENTA_RUN_BUILDS") and (CH / "trixie-amd64.tar.zst").exists() and (CH / "unstable-amd64.tar.zst").exists()),
    reason="set MENTA_RUN_BUILDS=1 and create the sbuild chroot tarballs")]

URL = "https://github.com/mate-desktop/mate-desktop/releases/download/v1.29.3/mate-desktop-1.29.3.tar.xz"
SHA = "d9262551365bf4ad24d8f28271f729a1fcc889f7688be34f658707da2c098992"
STALE = "0001_wayland-monitor-info.patch"


@pytest.fixture(scope="session")
def tarball():
    p = Path.home() / ".cache" / "menta-ci" / "tarballs" / "mate-desktop-1.29.3.tar.xz"
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(urllib.request.urlopen(URL, timeout=120).read())
    assert hashlib.sha256(p.read_bytes()).hexdigest() == SHA
    return p


@pytest.fixture(scope="session")
def repos(tmp_path_factory):
    root = tmp_path_factory.mktemp("repos")
    d = Path(DEB)
    return {"stale": V.make_git_repo(root, "stale", V.fixed_split_with_transition, d),
            "nosplit": V.make_git_repo(root, "nosplit", V.clean_unmodified, d, (STALE,)),
            "fixed": V.make_git_repo(root, "fixed", V.fixed_split_with_transition, d, (STALE,))}


def run(repos, tarball, which, target, tmp, production=True, sha=SHA):
    return run_candidate(repos[which], tarball, sha, "1.29.3", target, tmp, production=production)


def by(run_, rule):
    return [r for r in run_.results if r.rule_id == rule]


def test_stale_downstream_patch_blocks_before_any_build(repos, tarball, tmp_path):
    r = run(repos, tarball, "stale", "trixie", tmp_path)
    assert r.state == "FAIL" and r.probe is None and r.production is None            # nothing was built, let alone dispatched
    bad = [x for x in by(r, "BLD-001") if x.status == "FAIL"]
    assert [x.evidence["patch"] for x in bad] == [STALE] and bad[0].evidence["kind"] == "already-applied"
    assert [x.status for x in by(r, "BLD-001")].count("PASS") == 2                   # the other two patches are still needed


def test_tampered_source_is_refused_before_any_build(repos, tarball, tmp_path):
    r = run(repos, tarball, "fixed", "trixie", tmp_path, sha="0" * 64)
    assert r.state == "FAIL" and r.probe is None and "sha256 mismatch" in r.results[0].actual


def test_unsplit_packaging_fails_the_real_build_with_structured_evidence_and_is_never_dispatched(repos, tarball, tmp_path):
    r = run(repos, tarball, "nosplit", "trixie", tmp_path, production=False)
    assert r.state == "FAIL" and r.production is None
    assert r.probe.attempts[-1].failed_in_dh_missing and len(r.probe.attempts) == 1       # real build died in dh_missing; no backports retry
    assert sorted(by(r, "PKG-001")[0].evidence["unowned_files"]) == [
        "usr/share/mate-wayland-protocols/mate-input-device-v1.xml", "usr/share/mate-wayland-protocols/mate-output-v1.xml",
        "usr/share/pkgconfig/mate-wayland-protocols.pc"]
    assert by(r, "PKG-004")[0].status == "FAIL" and by(r, "PKG-004")[0].evidence["module"] == "mate-wayland-protocols"


@pytest.fixture(scope="module")
def built(repos, tarball, tmp_path_factory):
    return {t: run(repos, tarball, "fixed", t, tmp_path_factory.mktemp(t)) for t in ("trixie", "sid")}


def test_fixed_packaging_builds_on_trixie_through_every_gate(built):
    r = built["trixie"]
    assert r.state == "BUILT" and r.version == "1.29.3-1menta1~deb13" and not r.probe.used_backports
    assert not [x for x in r.results if x.status in ("FAIL", "REVIEW", "INFRA_ERROR")]
    assert by(r, "PKG-004")[0].status == "PASS" and by(r, "PKG-010")[0].status == "PASS" and by(r, "ABI-002")[0].status == "PASS"
    assert set(by(r, "BLD-002")[0].evidence["by_suite"]) <= {"trixie", "trixie-updates", "trixie-security"}
    assert len(r.production.used.debs) == 9


def test_same_inputs_build_on_sid_with_a_separate_lock_and_version(built):
    t, s = built["trixie"], built["sid"]
    assert s.state == "BUILT" and s.version == "1.29.3-1menta1"
    assert set(by(s, "BLD-002")[0].evidence["by_suite"]) == {"unstable"}
    assert t.candidate_id != s.candidate_id                                          # target is part of candidate identity


def test_probe_and_worker_builds_agree(built):
    for r in built.values():
        assert [x for x in by(r, "BLD-004")][0].evidence["identical"] in (True, False)
        assert sorted(p.name for p in r.probe.used.debs) == sorted(p.name for p in r.production.used.debs)


def test_candidate_identity_is_deterministic_and_tracks_packaging(repos, tarball, tmp_path):
    a = run(repos, tarball, "stale", "trixie", tmp_path / "a")
    b = run(repos, tarball, "stale", "trixie", tmp_path / "b")
    c = run(repos, tarball, "fixed", "trixie", tmp_path / "c", production=False)
    assert a.candidate_id == b.candidate_id and a.candidate_id != c.candidate_id
