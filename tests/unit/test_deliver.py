"""Delivery of VERIFIED builds into the artifacts layer."""
import datetime as dt
import hashlib
import subprocess
from pathlib import Path

from menta_ci import authorization as au
from menta_ci import deliver as dl
from menta_ci.artifacts_layer import ArtifactError, ArtifactStore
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
    def update(self, cid, **fields):
        for r in self.recs:
            if r["candidate_id"] == cid: r.update(fields)


def test_a_refused_delivery_parks_the_candidate_in_review_with_the_reason_and_continues(tmp_path):
    class Auths:
        def get(self, aid): raise KeyError(aid)
    recs = [{"candidate_id": "sha256:" + "1" * 64, "state": "VERIFIED", "authorization_id": "a", "evidence": {}},
            {"candidate_id": "sha256:" + "2" * 64, "state": "DISPATCHED", "authorization_id": "b", "evidence": {}}]
    st = _Store(recs)
    out = dl.deliver(st, Auths(), ArtifactStore(tmp_path / "art"), "o/a", lambda t, f: None, lambda s: [], None, lambda c: [])
    assert list(out) == ["sha256:" + "1" * 64] and out["sha256:" + "1" * 64].startswith("RETRY 1/3: KeyError") and st.moves == []   # still VERIFIED: retried next time
    recs[0]["evidence"] = {"delivery_attempts": 2}
    out = dl.deliver(st, Auths(), ArtifactStore(tmp_path / "art"), "o/a", lambda t, f: None, lambda s: [], None, lambda c: [])
    assert out["sha256:" + "1" * 64].startswith("REVIEW: KeyError") and st.moves[0][1] == "REVIEW" and "delivery refused" in st.moves[0][2]


def test_a_bundle_whose_recorded_path_is_gone_is_fetched_again_and_must_match_the_verified_digest(tmp_path, monkeypatch):
    import json
    from menta_ci import reconcile

    class Auths:
        def get(self, aid): return {"body": {"issued_at": "2026-12-07T09:17:00Z"}, "authorization_id": aid}
    monkeypatch.setattr(dl.au, "verify", lambda record, pub, now: {"candidate": {}})
    monkeypatch.setattr(dl, "accept_verified_bundle", lambda *a, **k: {})
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    (fresh / "a_1_all.deb").write_text("x")
    cid = "sha256:" + "3" * 64
    rec = {"candidate_id": cid, "state": "VERIFIED", "authorization_id": "a", "evidence": {"bundle_dir": str(tmp_path / "gone"), "bundle_digest": "WRONG"}}
    published = []
    st = _Store([rec])
    out = dl.deliver(st, Auths(), ArtifactStore(tmp_path / "art"), "o/a", lambda t, f: published.append(f), None, None, lambda c: [], fetch_bundle=lambda r, b: fresh)
    assert out[cid].startswith("RETRY") and "differs from the one that was verified" in out[cid] and published == []     # nothing is uploaded on a mismatch
    monkeypatch.setattr(reconcile, "bundle_digest", lambda d: "WRONG")
    rec["evidence"].pop("delivery_attempts", None)
    st2 = _Store([rec])
    out = dl.deliver(st2, Auths(), ArtifactStore(tmp_path / "art"), "o/a", lambda t, f: published.append(f), None, None, lambda c: [], fetch_bundle=lambda r, b: fresh)
    assert out[cid] == "PUBLISHED" and [p.name for p in published[0]] == ["a_1_all.deb"]


def test_the_recorded_asset_url_uses_the_name_github_will_serve():
    assert dl.github_asset_name("caja_1.29.2-1menta1~deb13_amd64.deb") == "caja_1.29.2-1menta1.deb13_amd64.deb"
    assert dl.github_asset_name("libx_1+b2_all.deb") == "libx_1+b2_all.deb"


def test_a_candidate_that_is_obsolete_or_a_duplicate_is_superseded_not_retried(tmp_path):
    class Auths:
        def get(self, aid): raise ArtifactError("pkg: 1.0 would downgrade 2.0")
    recs = [{"candidate_id": "sha256:" + "4" * 64, "state": "VERIFIED", "authorization_id": "a", "evidence": {}}]
    st = _Store(recs)
    out = dl.deliver(st, Auths(), ArtifactStore(tmp_path / "art"), "o/a", lambda t, f: None, lambda s: [], None, lambda c: [])
    assert out["sha256:" + "4" * 64].startswith("SUPERSEDED") and st.moves[0][1] == "SUPERSEDED"
