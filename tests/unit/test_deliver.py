"""Delivery of VERIFIED builds into the artifacts layer."""
import datetime as dt
import hashlib
import subprocess
from pathlib import Path

from menta_ci import authorization as au
from menta_ci import deliver as dl
from menta_ci.artifacts_layer import ArtifactStore
from menta_ci.store import Store


def test_release_tag_is_derived_from_the_candidate_id():
    assert dl.release_tag("sha256:" + "ab" * 32) == "build-" + "ab" * 8


def test_gh_publish_creates_then_uploads_with_clobber():
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        return type("P", (), {"returncode": 1 if cmd[2] == "view" and len(calls) == 1 else 0, "stderr": ""})()
    pub = dl.gh_publish_assets("o/a", runner)
    pub("build-x", [Path("a.deb")])            # release missing -> create
    pub("build-x", [Path("a.deb")])            # release present -> upload --clobber
    assert calls[1][:3] == ["gh", "release", "create"] and calls[3][:3] == ["gh", "release", "upload"] and "--clobber" in calls[3]


def test_nothing_verified_means_nothing_delivered(tmp_path):
    store = Store(tmp_path / "s")
    assert dl.deliver(store, au.AuthorizationStore(tmp_path / "a"), ArtifactStore(tmp_path / "art"), "o/a", lambda t, f: None, lambda s: [],
                      None, lambda c: []) == {}


class _Store:
    def __init__(self, recs): self.recs, self.moves = recs, []
    def all(self): return self.recs
    def transition(self, cid, new, reason, expect=None, **kw): self.moves.append((cid, new, reason))


def test_a_refused_delivery_parks_the_candidate_in_review_with_the_reason_and_continues(tmp_path):
    class Auths:
        def get(self, aid): raise KeyError(aid)
    recs = [{"candidate_id": "sha256:" + "1" * 64, "state": "VERIFIED", "authorization_id": "a", "evidence": {}},
            {"candidate_id": "sha256:" + "2" * 64, "state": "DISPATCHED", "authorization_id": "b", "evidence": {}}]
    st = _Store(recs)
    out = dl.deliver(st, Auths(), ArtifactStore(tmp_path / "art"), "o/a", lambda t, f: None, lambda s: [], None, lambda c: [])
    assert list(out) == ["sha256:" + "1" * 64] and out["sha256:" + "1" * 64].startswith("REVIEW: KeyError")
    assert st.moves[0][1] == "REVIEW" and "delivery refused" in st.moves[0][2]
