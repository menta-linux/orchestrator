"""The real worker (menta_ci.worker.run) refuses everything the authorization does not exactly bind. Refusals happen before any build."""
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci import authorization as au  # noqa: E402
from menta_ci import worker  # noqa: E402
from menta_ci.candidate import policy_digest, sha256_file  # noqa: E402
from menta_ci.results import Result  # noqa: E402
from menta_ci.targets import DEFAULT_POLICY  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)
GOOD = [Result(r, "PASS", "trixie", "ok") for r in ("BLD-001", *au.REQUIRED_RULES)]
REPO = "menta-linux/pkg-zzsrc"


class Case:
    def __init__(self, tmp: Path, **over):
        self.tmp = tmp
        self.priv, self.pub = au.generate_keypair()
        _, self.pubfile = au.write_keypair(self.priv, tmp / "keys")
        self.repo = synth.make_pkg_repo(tmp / "checkout")
        self.tb = tmp / "zzsrc-2.0.tar.xz"
        self.sha = synth.make_upstream_tarball(self.tb)
        self.commit = synth.git(self.repo, "rev-parse", "HEAD").strip()
        self.cand = dict(schema_version=1, source_package="zzsrc", upstream_version="2.0", source_sha256=self.sha, packaging_commit=self.commit,
                         target="trixie", architecture="amd64", environment_digest="e" * 64, policy_digest=policy_digest(DEFAULT_POLICY))
        self.cand.update(over.pop("cand", {}))
        kw = dict(repository=REPO, workflow="build.yml", candidate=self.cand, candidate_id="sha256:" + "1" * 64, build_environment="trixie-native",
                  version="2.0-1menta1~deb13", source={"url": "https://example.org/zzsrc-2.0.tar.xz", "sha256": self.cand["source_sha256"], "filename": "zzsrc-2.0.tar.xz"},
                  dependency_snapshot={"archive_digest": "d" * 64, "pool": []}, results=GOOD, now=NOW)
        kw.update(over)
        self.rec = au.issue(self.priv, **kw)
        self.auth = tmp / "auth.json"
        self.auth.write_text(json.dumps(self.rec))

    def run(self, **kw):
        args = dict(authorization=self.auth, public_key=self.pubfile, checkout=self.repo, repository=REPO, workflow="build.yml", out=self.tmp / "out",
                    workdir=self.tmp / "work", source_file=self.tb)
        args.update(kw)
        rc = worker.run(**args)
        res = json.loads((args["out"] / "worker-result.json").read_text())
        return rc, res


def refused(c, code, **kw):
    rc, res = c.run(**kw)
    assert rc == worker.REFUSED and res["status"] == "REFUSED" and res["refusal"] == code, res
    assert not list((c.tmp / "out").glob("*.deb")) and not (c.tmp / "work" / "build").exists()        # nothing was built
    return res


def test_a_valid_authorization_gets_past_every_check_up_to_the_build(tmp_path):
    c = Case(tmp_path, version="9.9-1")                         # the only thing wrong: authorized version differs from what prepare computes
    res = refused(c, "VERSION")
    assert "9.9-1" in res["detail"]


def test_no_authorization_means_no_build(tmp_path):
    c = Case(tmp_path)
    refused(c, "INPUT", authorization=tmp_path / "does-not-exist.json")
    (tmp_path / "junk.json").write_text("{}")
    refused(c, "MALFORMED", authorization=tmp_path / "junk.json")


def test_tampered_forged_and_expired_authorizations_are_refused(tmp_path):
    c = Case(tmp_path)
    t = json.loads(c.auth.read_text()); t["body"]["version"] = "6.6-1"; (tmp_path / "t.json").write_text(json.dumps(t))
    refused(c, "ID", authorization=tmp_path / "t.json")
    other, _ = au.generate_keypair()
    f = Case(tmp_path / "f"); f.rec = au.issue(other, repository=REPO, workflow="build.yml", candidate=f.cand, candidate_id="sha256:" + "1" * 64,
                                               build_environment="trixie-native", version="2.0-1menta1~deb13", source={"url": "https://e.org/x", "sha256": f.sha, "filename": "x.tar.xz"},
                                               dependency_snapshot={"archive_digest": "d" * 64, "pool": []}, results=GOOD, now=NOW)
    f.auth.write_text(json.dumps(f.rec))
    refused(f, "KEY")
    old = Case(tmp_path / "old", now=NOW - au.TTL - dt.timedelta(hours=1))
    refused(old, "EXPIRED")


@pytest.mark.parametrize("what", ["repository", "workflow", "commit", "dirty", "policy", "architecture", "target-env"])
def test_every_bound_input_is_compared_with_what_the_worker_actually_has(tmp_path, what):
    c = Case(tmp_path)
    if what == "repository":
        refused(c, "MISMATCH", repository="menta-linux/pkg-other")
    elif what == "workflow":
        refused(c, "MISMATCH", workflow="evil.yml")
    elif what == "commit":                                      # the checkout moved after authorization: a branch tip, not the authorized commit
        (c.repo / "debian/rules").write_text((c.repo / "debian/rules").read_text() + "# later\n")
        synth.git(c.repo, "add", "-A"); synth.git(c.repo, "commit", "-q", "-m", "later")
        res = refused(c, "MISMATCH")
        assert "packaging_commit" in res["detail"]
    elif what == "dirty":
        (c.repo / "debian/rules").write_text((c.repo / "debian/rules").read_text() + "# local\n")
        refused(c, "INPUT")
    elif what == "policy":
        shutil.copytree(DEFAULT_POLICY, tmp_path / "pol")
        (tmp_path / "pol/lintian.toml").write_text((tmp_path / "pol/lintian.toml").read_text() + "# weaker\n")
        res = refused(c, "MISMATCH", policy_dir=tmp_path / "pol")
        assert "policy_digest" in res["detail"]
    elif what == "architecture":
        refused(c, "MISMATCH", arch="arm64")
    else:
        refused(Case(tmp_path / "x", build_environment="no-such-env"), "TARGET")


def test_source_that_differs_from_the_authorized_digest_is_refused(tmp_path):
    c = Case(tmp_path)
    evil = tmp_path / "evil.tar.xz"
    synth.make_upstream_tarball(evil, files={"hello.txt": "evil\n"})
    res = refused(c, "SOURCE-DIGEST", source_file=evil)
    assert c.sha in res["detail"]


def test_missing_or_altered_prerequisite_builds_are_refused(tmp_path):
    pool = tmp_path / "pool"; pool.mkdir()
    (pool / "libdep_1.0_amd64.deb").write_bytes(b"genuine")
    good = sha256_file(pool / "libdep_1.0_amd64.deb")
    c = Case(tmp_path, dependency_snapshot={"archive_digest": "d" * 64, "pool": [{"package": "libdep", "version": "1.0", "sha256": good}]})
    refused(c, "POOL-DIGEST", pool_dir=None)                                     # not provided at all
    (pool / "libdep_1.0_amd64.deb").write_bytes(b"altered")
    refused(c, "POOL-DIGEST", pool_dir=pool)


def test_a_source_that_does_not_apply_cleanly_is_refused_before_building(tmp_path):
    c = Case(tmp_path)
    (c.repo / "debian/patches").mkdir()
    (c.repo / "debian/patches/series").write_text("0001.patch\n")
    (c.repo / "debian/patches/0001.patch").write_text(synth.PATCH_OK.replace("hello", "nothello"))
    synth.git(c.repo, "add", "-A"); synth.git(c.repo, "commit", "-q", "-m", "patch")
    c2 = Case(tmp_path / "c2")                                                   # re-authorize for the new HEAD with a stale patch
    shutil.rmtree(c2.repo); shutil.copytree(c.repo, c2.repo)
    c2.cand["packaging_commit"] = synth.git(c2.repo, "rev-parse", "HEAD").strip()
    c3 = Case(tmp_path / "c3", cand={"packaging_commit": c2.cand["packaging_commit"]})
    shutil.rmtree(c3.repo); shutil.copytree(c.repo, c3.repo)
    refused(c3, "VERSION")                                                       # prepare reports the failing patch: no dsc, no build


def test_refusal_never_leaks_through_an_exception_and_writes_a_result(tmp_path):
    c = Case(tmp_path)
    rc, res = c.run(workflow="x.yml")
    assert rc == worker.REFUSED and set(res) >= {"status", "refusal", "detail", "worker"}
