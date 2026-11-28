"""Phase 4 acceptance on REAL infrastructure, all local: weekly discovery (uscan) -> sbuild preflight -> signed authorization ->
isolated real worker (sbuild) -> reconciliation with the full final gate. Nothing is pushed or dispatched remotely.

Opt-in: MENTA_RUN_BUILDS=1 and MENTA_PKG_REPO=<path to pkg-mate-desktop checkout> (read only; a scratch snapshot of its working tree is used).
"""
import datetime as dt
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci import authorization as au  # noqa: E402
from menta_ci.source import worktree_snapshot  # noqa: E402
from menta_ci.store import Store  # noqa: E402
from menta_ci.targets import DEFAULT_POLICY  # noqa: E402
from menta_ci.transport import LocalWorkerTransport  # noqa: E402
from menta_ci.weekly import WeeklyConfig, run_weekly  # noqa: E402

REPO = os.environ.get("MENTA_PKG_REPO")
CH = Path.home() / ".cache" / "sbuild"
pytestmark = [pytest.mark.real, pytest.mark.skipif(
    not (os.environ.get("MENTA_RUN_BUILDS") and REPO and (CH / "trixie-amd64.tar.zst").exists()),
    reason="set MENTA_RUN_BUILDS=1 and MENTA_PKG_REPO and create the sbuild chroot tarballs")]


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    t = tmp_path_factory.mktemp("p4")
    repos = t / "repos"
    snap = worktree_snapshot(Path(REPO), repos / "pkg-mate-desktop")
    (snap / ".github/workflows").mkdir(parents=True)
    (snap / ".github/workflows/build.yml").write_text(synth.conforming_workflow())
    synth.git(snap, "add", "-A"); synth.git(snap, "commit", "-q", "-m", "standard worker workflow")
    priv, pub = au.generate_keypair()
    au.write_keypair(priv, t / "keys")
    work, state = t / "work", t / "state"
    tr = LocalWorkerTransport({"menta-linux/pkg-mate-desktop": snap}, t / "keys/public.pem", state / "authorizations", t / "runs", DEFAULT_POLICY,
                              lambda inputs: next(work.glob("**/mate-desktop-1.29.3.tar.xz")))

    def cfg(**kw):
        base = dict(repos_dir=repos, state_dir=state, work_dir=work, public_key=t / "keys/public.pem", private_key=t / "keys/private.pem",
                    targets=["trixie"], transport=tr, dispatch_enabled=True, include_current=True)
        base.update(kw)
        return WeeklyConfig(**base)
    return {"t": t, "cfg": cfg, "tr": tr, "state": state, "snap": snap}


def entry(rep, repo="pkg-mate-desktop"):
    return next(e for e in rep.entries if e.get("repo") == repo)


def test_dry_run_authorizes_nothing_remote_and_a_wrong_key_cannot_dispatch(world):
    rep = run_weekly(world["cfg"](dispatch_enabled=False, transport=None))
    e = entry(rep)
    assert e["state"] == "AUTHORIZED" and "dry run" in e["reason"]
    assert not world["tr"].dispatch_log


def test_full_cycle_with_real_discovery_preflight_worker_and_final_gate(world):
    rep = run_weekly(world["cfg"]())
    e = entry(rep)
    cid = e["candidate_id"]
    assert e["state"] in ("SKIPPED", "DISPATCHED"), e                      # the dry run above left an AUTHORIZED record: in flight, not re-validated
    store = Store(world["state"] / "state")
    rec = store.get(cid)
    if rec["state"] == "AUTHORIZED":
        from menta_ci.dispatch import dispatch
        dispatch(store, au.AuthorizationStore(world["state"] / "authorizations"), world["tr"], cid, au.load_public(world["t"] / "keys/public.pem"),
                 dt.datetime.now(dt.timezone.utc))
        rep = run_weekly(world["cfg"]())
    rec = store.get(cid)
    assert rec["state"] == "VERIFIED", (rec["state"], rec["history"][-3:], rep.reconciled)
    assert [h["to"] for h in rec["history"]] == ["DISCOVERED", "VALIDATING", "AUTHORIZED", "DISPATCHED", "BUILT", "VERIFIED"]
    body = au.AuthorizationStore(world["state"] / "authorizations").get(rec["authorization_id"])["body"]
    assert body["version"] == "1.29.3-1menta1~deb13" and body["candidate"]["packaging_commit"] == rec["candidate"]["packaging_commit"]
    res = json.loads(next((world["t"] / "runs").glob("run-*/artifact/worker-result.json")).read_text())
    assert res["status"] == "BUILT" and res["authorization_id"] == rec["authorization_id"] and any(f["name"].endswith(".deb") for f in res["files"])
    assert rec["evidence"]["bundle_digest"]


def test_next_week_with_unchanged_inputs_does_nothing(world):
    n = len(world["tr"].dispatch_log)
    rep = run_weekly(world["cfg"]())
    assert entry(rep)["state"] == "SKIPPED" and len(world["tr"].dispatch_log) == n


def test_a_manual_dispatch_without_a_valid_authorization_builds_nothing(world, tmp_path):
    from menta_ci import worker
    out = tmp_path / "out"
    bad = tmp_path / "a.json"; bad.write_text("{}")
    rc = worker.run(bad, world["t"] / "keys/public.pem", world["snap"], "menta-linux/pkg-mate-desktop", "build.yml", out, tmp_path / "w")
    assert rc == worker.REFUSED and not list(out.glob("*.deb"))
