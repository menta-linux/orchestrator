"""Authorization -> dispatch -> reconcile protocol against scripted mock transports (no remote, no builds)."""
import datetime as dt
import json
import shutil
from pathlib import Path

import pytest

from menta_ci import authorization as au
from menta_ci.candidate import sha256_file
from menta_ci.dispatch import DispatchRefused, dispatch
from menta_ci.reconcile import Outcome, artifact_name, bundle_digest, reconcile_all, reconcile_candidate, run_name
from menta_ci.results import Result
from menta_ci.store import StateError, Store
from menta_ci.transport import GitHubTransport, MockTransport, TransportError

NOW = dt.datetime(2026, 12, 1, 9, 0, 0, tzinfo=dt.timezone.utc)
REPO, WF = "menta-linux/pkg-zz", "build.yml"
CAND = dict(schema_version=1, source_package="zz", upstream_version="2.0", source_sha256="a" * 64, packaging_commit="c" * 40,
            target="trixie", architecture="amd64", environment_digest="e" * 64, policy_digest="b" * 64)
GOOD = [Result(r, "PASS", "trixie", "ok") for r in ("BLD-001", *au.REQUIRED_RULES)]
OK_GATE = lambda bundle, body, rec: [Result("PKG-010", "PASS", "trixie", "ok")]


class Env:
    def __init__(self, tmp, n=1):
        self.tmp = tmp
        self.priv, self.pub = au.generate_keypair()
        self.store = Store(tmp / "state", clock=lambda: NOW)
        self.auths = au.AuthorizationStore(tmp / "auth")
        self.cids = []
        for i in range(n):
            self.add(i)

    def add(self, i=0, priv=None):
        cand = {**CAND, "upstream_version": f"2.{i}", "source_package": f"zz{i}" if i else "zz"}
        import hashlib
        cid = "sha256:" + hashlib.sha256(f"candidate-{i}".encode()).hexdigest()
        self.store.create(cid, cand, REPO, "v", "e" * 64)
        self.store.transition(cid, "VALIDATING", "x")
        rec = au.issue(priv or self.priv, repository=REPO, workflow=WF, candidate=cand, candidate_id=cid, build_environment="trixie-native",
                       version=f"2.{i}-1menta1~deb13", source={"url": "https://e.org/x.tar.xz", "sha256": "a" * 64, "filename": "x.tar.xz"},
                       dependency_snapshot={"archive_digest": "d" * 64, "pool": []}, results=GOOD, now=NOW)
        self.auths.put(rec)
        self.store.transition(cid, "AUTHORIZED", "authorized", authorization_id=rec["authorization_id"])
        self.cids.append(cid)
        return cid

    def body(self, cid):
        return self.auths.get(self.store.get(cid)["authorization_id"])["body"]

    def bundle(self, out: Path, cid, status="BUILT", mutate=None, extra_files=None):
        """Worker output consistent with the authorization (then optionally corrupted)."""
        rec = self.store.get(cid)
        body = self.body(cid)
        out.mkdir(parents=True, exist_ok=True)
        names = ["a_1_amd64.deb", "a_1_amd64.changes", "a_1_amd64.buildinfo", "a_1.dsc"]
        for n in names:
            (out / n).write_text(f"content of {n}\n")
        for n, c in (extra_files or {}).items():
            (out / n).write_text(c)
        res = {"schema_version": 1, "status": status, "candidate_id": cid, "authorization_id": rec["authorization_id"], "repository": REPO, "workflow": WF,
               "packaging_commit": body["candidate"]["packaging_commit"], "source_sha256": body["candidate"]["source_sha256"],
               "build_environment": "trixie-native", "version": body["version"],
               "files": [{"name": n, "size": (out / n).stat().st_size, "sha256": sha256_file(out / n)} for n in sorted(p.name for p in out.iterdir())]}
        if mutate:
            mutate(res, out)
        (out / "worker-result.json").write_text(json.dumps(res))
        return out

    def worker(self, **bundle_kw):
        def w(repo, inputs, out):
            self.bundle(out, inputs["candidate_id"], **bundle_kw)
            return "success"
        return w

    def go(self, tr, cid=None, now=NOW + dt.timedelta(minutes=30), gate=OK_GATE, **kw):
        cid = cid or self.cids[0]
        return reconcile_candidate(self.store, self.auths, tr, cid, self.pub, self.tmp / "fetch", gate, now, **kw)

    def disp(self, tr, cid=None, now=NOW):
        return dispatch(self.store, self.auths, tr, cid or self.cids[0], self.pub, now)


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


# ---------------- happy path and protocol shape ----------------
def test_end_to_end_with_identifier_only_inputs(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    entry = env.disp(tr)
    assert tr.dispatch_log[0]["inputs"] == {"candidate_id": env.cids[0], "authorization_id": env.store.get(env.cids[0])["authorization_id"]}   # ids only
    assert tr.dispatch_log[0]["run_name"] == run_name(env.cids[0]) and entry["workflow"] == WF
    assert env.store.get(env.cids[0])["state"] == "DISPATCHED"
    out = env.go(tr)
    assert out.state == "VERIFIED" and env.store.get(env.cids[0])["state"] == "VERIFIED"
    assert [h["to"] for h in env.store.get(env.cids[0])["history"]] == ["DISCOVERED", "VALIDATING", "AUTHORIZED", "DISPATCHED", "BUILT", "VERIFIED"]


def test_lost_dispatch_response_is_recovered_by_correlation_name(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs", lose_response=True, page_size=1)
    env.disp(tr)
    assert env.store.get(env.cids[0])["dispatches"][0]["run_id"] is None              # we never learned the run id
    assert env.go(tr).state == "VERIFIED"                                              # ...and did not need it


def test_all_pages_of_run_listing_are_walked_and_foreign_runs_are_not_confused(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs", page_size=1)
    for k in range(5):                                                                   # other candidates' runs in the same workflow
        d = tmp_path / f"other{k}"; d.mkdir(); (d / "x").write_text("x")
        tr.inject_run(REPO, WF, "menta-build deadbeef" + str(k), d)
    env.disp(tr)
    assert [r.name for r in tr.find_runs(REPO, WF, run_name(env.cids[0]))] == [run_name(env.cids[0])]
    assert env.go(tr).state == "VERIFIED"


def test_second_dispatch_of_the_same_candidate_is_refused(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    env.disp(tr)
    with pytest.raises(DispatchRefused, match="not AUTHORIZED"):
        env.disp(tr)
    assert len(tr.dispatch_log) == 1


def test_dry_run_dispatch_changes_nothing(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    e = dispatch(env.store, env.auths, tr, env.cids[0], env.pub, NOW, dry_run=True)
    assert e["dry_run"] and not tr.dispatch_log and env.store.get(env.cids[0])["state"] == "AUTHORIZED"


def test_unauthorized_or_failed_preflight_candidates_are_never_dispatched(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    held = env.add(1)
    env.store.transition(held, "REVIEW", "x") if False else None
    s = Store(tmp_path / "s2")
    s.create("sha256:" + "9" * 64, CAND, REPO, "v", "e" * 64)
    s.transition("sha256:" + "9" * 64, "VALIDATING", "x"); s.transition("sha256:" + "9" * 64, "FAIL", "preflight failed")
    with pytest.raises(DispatchRefused, match="not AUTHORIZED"):
        dispatch(s, env.auths, tr, "sha256:" + "9" * 64, env.pub, NOW)
    assert not tr.dispatch_log


def test_expired_authorization_is_not_dispatched_and_is_superseded(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    with pytest.raises(DispatchRefused, match="EXPIRED"):
        env.disp(tr, now=NOW + au.TTL + dt.timedelta(minutes=1))
    assert env.store.get(env.cids[0])["state"] == "SUPERSEDED" and not tr.dispatch_log


def test_failed_dispatch_call_is_infra_error_and_is_retried_in_budget(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs", fail_dispatch=True)
    with pytest.raises(Exception, match="422"):
        env.disp(tr)
    rec = env.store.get(env.cids[0])
    assert rec["state"] == "INFRA_ERROR"
    assert env.store.needs_work(rec["candidate"], rec["candidate_id"], "e" * 64)[0]          # transient: retry allowed (bounded)


# ---------------- reconciliation: waiting, timeouts, infrastructure ----------------
def test_pending_while_the_worker_runs_then_completes(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs", auto_complete=False)
    env.disp(tr)
    assert env.go(tr).state == "PENDING"
    rid = next(iter(tr.runs))
    env.bundle(tr.runs[rid]["dir"], env.cids[0]); tr.complete(rid)
    assert env.go(tr).state == "VERIFIED"


def test_no_run_ever_appears_becomes_infra_error_after_the_timeout_only(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    env.store.add_dispatch(env.cids[0], {"at": NOW.strftime(au.FMT), "transport": "mock"})              # recorded, but no run exists
    assert env.go(tr, now=NOW + dt.timedelta(minutes=5)).state == "PENDING"
    out = env.go(tr, now=NOW + dt.timedelta(hours=3))
    assert out.state == "INFRA_ERROR" and "no worker run appeared" in out.reason


@pytest.mark.parametrize("how", ["no-artifact", "expired", "failed-run"])
def test_missing_expired_or_failed_artifact_is_infra_error_not_success(env, tmp_path, how):
    tr = MockTransport(None, tmp_path / "runs")
    env.disp(tr)
    rid = next(iter(tr.runs))
    tr.complete(rid, "success" if how != "failed-run" else "failure")
    if how == "expired":
        env.bundle(tr.runs[rid]["dir"], env.cids[0]); tr.runs[rid]["expired"] = True
    out = env.go(tr)
    assert out.state == "INFRA_ERROR" and env.store.get(env.cids[0])["state"] == "INFRA_ERROR"


def test_worker_reporting_a_build_failure_is_FAIL_with_attempt_evidence(env, tmp_path):
    tr = MockTransport(env.worker(status="FAIL", mutate=lambda r, o: r.update(attempts=[{"kind": "build"}])), tmp_path / "runs")
    env.disp(tr)
    assert env.go(tr).state == "FAIL"
    assert env.store.get(env.cids[0])["evidence"]["worker"] == [{"kind": "build"}]


# ---------------- reconciliation: never trust the bundle ----------------
@pytest.mark.parametrize("field,val", [("packaging_commit", "d" * 40), ("source_sha256", "0" * 64), ("candidate_id", "sha256:" + "f" * 64),
                                       ("authorization_id", "0" * 64), ("build_environment", "sid"), ("version", "9.9-1"), ("repository", "menta-linux/other"),
                                       ("workflow", "evil.yml")])
def test_any_claim_that_differs_from_the_stored_authorization_rejects_the_result(env, tmp_path, field, val):
    tr = MockTransport(env.worker(mutate=lambda r, o: r.update({field: val})), tmp_path / "runs")
    env.disp(tr)
    out = env.go(tr)
    assert out.state == "REVIEW" and field in out.reason and env.store.get(env.cids[0])["state"] == "REVIEW"


def test_file_tampering_unlisted_or_missing_files_reject_the_result(env, tmp_path):
    cases = {"digest": lambda r, o: (o / "a_1_amd64.deb").write_text("tampered"),
             "unlisted": lambda r, o: (o / "extra.deb").write_text("smuggled"),
             "missing": lambda r, o: (o / "a_1_amd64.deb").unlink(),
             "unsafe-name": lambda r, o: r["files"].append({"name": "../escape", "size": 0, "sha256": "0" * 64})}
    for name, mut in cases.items():
        e = Env(tmp_path / name)
        tr = MockTransport(e.worker(mutate=mut), tmp_path / name / "runs")
        e.disp(tr)
        assert e.go(tr).state == "REVIEW", name


def test_bundle_without_changes_or_debs_is_not_a_built_bundle(env, tmp_path):
    def strip(r, o):
        for f in list(o.glob("*.deb")): f.unlink()
        r["files"] = [x for x in r["files"] if not x["name"].endswith(".deb")]
    tr = MockTransport(env.worker(mutate=strip), tmp_path / "runs")
    env.disp(tr)
    out = env.go(tr)
    assert out.state == "REVIEW" and "no .deb" in out.reason


def test_a_worker_refusal_is_recorded_as_a_rejected_result(env, tmp_path):
    def w(repo, inputs, out):
        (out / "worker-result.json").write_text(json.dumps({"status": "REFUSED", "refusal": "SIGNATURE", "detail": "signature invalid"}))
        return "failure"
    tr = MockTransport(w, tmp_path / "runs")
    env.disp(tr)
    out = env.go(tr)
    assert out.state == "REVIEW" and "refused" in out.reason


def test_authorization_signed_by_the_wrong_key_is_not_honoured(tmp_path):
    e = Env(tmp_path, n=0)
    other, _ = au.generate_keypair()
    cid = e.add(0, priv=other)                                    # attacker-issued record in the store
    tr = MockTransport(e.worker(), tmp_path / "runs")
    with pytest.raises(DispatchRefused, match="KEY"):
        e.disp(tr, cid)
    assert not tr.dispatch_log


def test_unknown_stale_and_already_reconciled_results_are_ignored(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    assert env.go(tr, cid="sha256:" + "7" * 64).state == "UNKNOWN"
    env.disp(tr)
    assert env.go(tr).state == "VERIFIED"
    again = env.go(tr)
    assert again.state == "IGNORED" and env.store.get(env.cids[0])["state"] == "VERIFIED"      # a late/replayed result changes nothing


def test_runs_outside_the_authorization_window_are_stale(env, tmp_path):
    tr = MockTransport(None, tmp_path / "runs")
    env.disp(tr)
    rid = next(iter(tr.runs))
    env.bundle(tr.runs[rid]["dir"], env.cids[0]); tr.complete(rid)
    tr.runs[rid]["created"] = "2026-12-09T09:00:00Z"                   # long after expiry
    fresh = env.go(tr, now=NOW + dt.timedelta(minutes=1))              # right after dispatch the new run may not be listed yet: wait
    assert fresh.state == "PENDING" and any("stale" in n for n in fresh.notes) and env.store.get(env.cids[0])["state"] == "DISPATCHED"
    out = env.go(tr, now=NOW + dt.timedelta(hours=3))
    assert out.state == "INFRA_ERROR" and any("stale" in n for n in out.notes)


def test_identical_duplicate_runs_are_accepted_once_and_differing_ones_are_quarantined(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    env.disp(tr)
    d = tmp_path / "dup"; env.bundle(d, env.cids[0])
    tr.inject_run(REPO, WF, run_name(env.cids[0]), d)                 # a second run, byte-identical output
    out = env.go(tr)
    assert out.state == "VERIFIED" and any("duplicate" in n for n in out.notes)
    e2 = Env(tmp_path / "e2")
    tr2 = MockTransport(e2.worker(), tmp_path / "e2" / "runs")
    e2.disp(tr2)
    d2 = tmp_path / "e2" / "dup"; e2.bundle(d2, e2.cids[0], extra_files={"a_2.deb": "different"})
    tr2.inject_run(REPO, WF, run_name(e2.cids[0]), d2)
    assert e2.go(tr2).state == "REVIEW"


def test_final_gate_failures_hold_the_candidate(env, tmp_path):
    for status, expect in (("FAIL", "FAIL"), ("REVIEW", "REVIEW"), ("INFRA_ERROR", "INFRA_ERROR")):
        e = Env(tmp_path / status)
        tr = MockTransport(e.worker(), tmp_path / status / "runs")
        e.disp(tr)
        gate = lambda b, body, rec, s=status: [Result("PKG-010", s, "trixie", "gate says no", {"a": 1}, expected="e", actual="a", reproduction="r")]
        assert e.go(tr, gate=gate).state == expect and e.store.get(e.cids[0])["state"] == expect


def test_one_broken_candidate_does_not_stop_the_others(tmp_path):
    e = Env(tmp_path, n=3)
    good = e.worker()

    class Flaky(MockTransport):
        def find_runs(self, repo, workflow, name):
            if name == run_name(e.cids[1]):
                raise RuntimeError("API exploded")
            return super().find_runs(repo, workflow, name)
    tr = Flaky(good, tmp_path / "runs")
    for c in e.cids:
        e.disp(tr, c)
    out = reconcile_all(e.store, e.auths, tr, e.pub, tmp_path / "fetch", OK_GATE, NOW + dt.timedelta(minutes=30))
    assert [out[c].state for c in e.cids] == ["VERIFIED", "INFRA_ERROR", "VERIFIED"] and "API exploded" in out[e.cids[1]].reason


def test_reconciliation_is_idempotent(env, tmp_path):
    tr = MockTransport(env.worker(), tmp_path / "runs")
    env.disp(tr)
    a = reconcile_all(env.store, env.auths, tr, env.pub, tmp_path / "f", OK_GATE, NOW + dt.timedelta(minutes=30))
    b = reconcile_all(env.store, env.auths, tr, env.pub, tmp_path / "f", OK_GATE, NOW + dt.timedelta(minutes=31))
    assert [o.state for o in a.values()] == ["VERIFIED"] and b == {}                       # nothing left to do the second time


# ---------------- GitHub transport (fake HTTP; real remote is disabled) ----------------
def test_github_transport_is_disabled_unless_explicitly_allowed():
    with pytest.raises(TransportError, match="disabled"):
        GitHubTransport("token")


def fake_http(runs=None, status=204, pages=None):
    calls = []

    def req(method, url, body=None, raw=False):
        calls.append((method, url, body))
        if method == "POST":
            return status, {} if status == 204 else {"message": "no"}
        if "/runs?" in url and "/artifacts" not in url:
            page = int(url.split("page=")[-1])
            allruns = runs or []
            return 200, {"workflow_runs": allruns[(page - 1) * 100: page * 100]}
        return 200, {"artifacts": []}
    return req, calls


def test_github_dispatch_sends_only_ids_and_checks_the_204():
    req, calls = fake_http()
    t = GitHubTransport("t", allow_remote=True, request=req)
    assert t.dispatch(REPO, WF, "refs/heads/main", {"candidate_id": "c", "authorization_id": "a"}, "n") is None
    assert calls[0][0] == "POST" and calls[0][2] == {"ref": "refs/heads/main", "inputs": {"candidate_id": "c", "authorization_id": "a"}}
    req2, _ = fake_http(status=422)
    with pytest.raises(TransportError, match="422"):
        GitHubTransport("t", allow_remote=True, request=req2).dispatch(REPO, WF, "r", {}, "n")


def test_github_run_listing_follows_every_page():
    allruns = [{"id": i, "name": "menta-build x" if i % 150 == 0 else "other", "status": "completed", "conclusion": "success", "created_at": "2026-12-01T09:00:00Z"}
               for i in range(1, 451)]
    req, calls = fake_http(runs=allruns)
    found = GitHubTransport("t", allow_remote=True, request=req).find_runs(REPO, WF, "menta-build x")
    assert [r.run_id for r in found] == ["150", "300", "450"] and len([c for c in calls if "page=" in c[1]]) == 5


def test_github_pagination_is_bounded_and_zip_slip_is_rejected(tmp_path):
    allruns = [{"id": i, "name": "o", "status": "completed", "created_at": "z"} for i in range(1, 10001)]
    req, _ = fake_http(runs=allruns)
    with pytest.raises(TransportError, match="pagination limit"):
        GitHubTransport("t", allow_remote=True, request=req, page_limit=3).find_runs(REPO, WF, "x")
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../evil", "x")
    t = GitHubTransport("t", allow_remote=True, request=lambda m, u, b=None, raw=False: (200, buf.getvalue()))
    from menta_ci.transport import Artifact
    with pytest.raises(TransportError, match="escapes"):
        t.download_artifact(REPO, Artifact("1", "n"), tmp_path / "dest")
    assert not (tmp_path / "evil").exists()


def test_central_smoke_test_refuses_to_pass_when_it_tests_nothing(tmp_path):
    """Regression from a real run: the smoke test once passed vacuously with an empty package list."""
    import subprocess
    (tmp_path / "debian").mkdir()
    (tmp_path / "debian/control").write_text("Source: surely-not-installed-source\n\nPackage: x\n")
    script = Path(__file__).parents[2] / "policy/autopkgtest/central-smoke"
    p = subprocess.run(["sh", str(script)], env={"AUTOPKGTEST_TREE": str(tmp_path), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
    assert p.returncode == 1 and "nothing was tested" in p.stdout
    (tmp_path / "debian/control").write_text("not a control file\n")
    p2 = subprocess.run(["sh", str(script)], env={"AUTOPKGTEST_TREE": str(tmp_path), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
    assert p2.returncode == 1 and "cannot determine the source package" in p2.stdout


def test_dispatch_without_a_ref_uses_the_repositorys_default_branch():
    calls = []

    def req(method, url, body=None, raw=False):
        calls.append((method, url, body))
        return (200, {"default_branch": "master"}) if method == "GET" else (204, {})
    assert GitHubTransport("t", allow_remote=True, request=req).dispatch(REPO, WF, "", {"candidate_id": "c"}, "n") is None
    assert calls[-1][2]["ref"] == "refs/heads/master"


def test_the_token_never_follows_a_redirect_to_another_host():
    import urllib.request
    from menta_ci.transport import _DropAuthOnCrossHostRedirect
    h = _DropAuthOnCrossHostRedirect()
    req = urllib.request.Request("https://api.github.com/repos/o/r/actions/artifacts/1/zip", headers={"Authorization": "Bearer secret"})
    other = h.redirect_request(req, None, 302, "Found", {}, "https://pipelines.actions.githubusercontent.com/blob?sig=x")
    same = h.redirect_request(req, None, 302, "Found", {}, "https://api.github.com/elsewhere")
    assert other.get_header("Authorization") is None and same.get_header("Authorization") == "Bearer secret"


def test_a_candidate_left_built_by_a_dead_run_is_parked_for_retry_not_forgotten(tmp_path):
    from menta_ci.reconcile import reconcile_all
    from menta_ci.store import Store
    store = Store(tmp_path)
    cand = {"schema_version": 1, "source_package": "p", "upstream_version": "1", "source_sha256": "a" * 64, "packaging_commit": "b" * 40, "target": "trixie",
            "architecture": "amd64", "environment_digest": "d" * 64, "policy_digest": "e" * 64}
    cid = "sha256:" + "7" * 64
    store.create(cid, cand, "pkg-p", "1", "d" * 64)
    for new in ("VALIDATING", "AUTHORIZED", "DISPATCHED", "BUILT"):
        store.transition(cid, new, "x")
    out = reconcile_all(store, None, None, None, tmp_path / "f", None, None)
    assert out[cid].state == "INFRA_ERROR" and store.get(cid)["state"] == "INFRA_ERROR"
    assert store.needs_work(cand, cid, "d" * 64)[0] is True                      # and a later weekly run retries it
