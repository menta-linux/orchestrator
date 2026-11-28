"""Central weekly run with injected collaborators: discovery, decisions, authorization, dispatch, reconcile, isolation (no builds, no network)."""
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci import authorization as au  # noqa: E402
from menta_ci.candidate import sha256_file  # noqa: E402
from menta_ci.pipeline import CandidateRun  # noqa: E402
from menta_ci.plan import Upstream  # noqa: E402
from menta_ci.reconcile import artifact_name  # noqa: E402
from menta_ci.results import Result  # noqa: E402
from menta_ci.store import Store  # noqa: E402
from menta_ci.transport import MockTransport  # noqa: E402
from menta_ci.weekly import WeeklyConfig, run_weekly  # noqa: E402

NOW = dt.datetime(2026, 12, 7, 9, 17, 0, tzinfo=dt.timezone.utc)
GOOD = [Result(r, "PASS", "trixie", "ok") for r in ("BLD-001", *au.REQUIRED_RULES)]
WF = synth.conforming_workflow()


class FakeSnap:
    def digest(self):
        return "d" * 64


class World:
    def __init__(self, tmp):
        self.tmp = tmp
        self.repos = tmp / "repos"
        self.repos.mkdir()
        self.priv, self.pub = au.generate_keypair()
        au.write_keypair(self.priv, tmp / "keys")
        self.upstream: dict[str, Upstream] = {}
        self.tarballs: dict[tuple[str, str], bytes] = {}
        self.preflight_results: dict[str, list[Result]] = {}
        self.preflight_state: dict[str, str] = {}
        self.preflight_raises: set[str] = set()
        self.calls: list[str] = []
        self.transport = MockTransport(self._worker, tmp / "runs", base_time=NOW.strftime(au.FMT))
        self.clock = NOW

    def add_repo(self, name, source=None, build_depends="debhelper-compat (= 13)", provides=None, watch=True, workflow=True, upstream="newer", latest="2.0"):
        repo = synth.make_pkg_repo(self.repos / name, source=source or name[4:])
        ctl = repo / "debian/control"
        ctl.write_text(ctl.read_text().replace("debhelper-compat (= 13)", build_depends))
        if provides:
            ctl.write_text(ctl.read_text().replace(f"Package: {source or name[4:]}\n", f"Package: {source or name[4:]}\nProvides: {provides}\n"))
        if workflow:
            (repo / ".github/workflows").mkdir(parents=True)
            (repo / ".github/workflows/build.yml").write_text(WF)
        if not watch:
            (repo / "debian/watch").unlink()
        synth.git(repo, "add", "-A")
        if synth.git(repo, "status", "--porcelain").strip():
            synth.git(repo, "commit", "-q", "-m", "more")
        self.upstream[name] = Upstream(upstream, "1.0", latest, "https://example.org/x.tar.xz")
        return repo

    def commit_change(self, name):
        repo = self.repos / name
        (repo / "debian/rules").write_text((repo / "debian/rules").read_text() + f"# change {len(list(repo.glob('*')))}\n")
        synth.git(repo, "add", "-A"); synth.git(repo, "commit", "-q", "-m", "fix")

    # ---- injected collaborators
    def fetch(self, repo_dir, version, dest):
        dest.mkdir(parents=True, exist_ok=True)
        f = dest / f"{repo_dir.name[4:]}-{version}.tar.xz"
        f.write_bytes(self.tarballs.get((repo_dir.name, version), f"{repo_dir.name}-{version}".encode()))
        return f, "https://example.org/" + f.name

    def preflight(self, repo_dir, tarball, sha, version, target, workdir, arch="amd64", **kw):
        n = repo_dir.name
        self.calls.append(n)
        if n in self.preflight_raises:
            raise RuntimeError("sbuild exploded")
        state = self.preflight_state.get(n, "BUILT")
        return CandidateRun(state, "", f"{version}-1menta1~deb13", self.preflight_results.get(n, list(GOOD)))

    def _worker(self, repo, inputs, out):
        auths = au.AuthorizationStore(self.tmp / "state" / "authorizations")
        rec = auths.get(inputs["authorization_id"])
        body = rec["body"]
        for n in ("a_1_amd64.deb", "a_1_amd64.changes", "a_1_amd64.buildinfo", "a_1.dsc"):
            (out / n).write_text(n)
        res = {"schema_version": 1, "status": "BUILT", "candidate_id": body["candidate_id"], "authorization_id": rec["authorization_id"],
               "repository": body["repository"], "workflow": body["workflow"], "packaging_commit": body["candidate"]["packaging_commit"],
               "source_sha256": body["candidate"]["source_sha256"], "build_environment": body["build_environment"], "version": body["version"],
               "files": [{"name": p.name, "size": p.stat().st_size, "sha256": sha256_file(p)} for p in sorted(out.iterdir())]}
        (out / "worker-result.json").write_text(json.dumps(res))
        return "success"

    def cfg(self, **kw):
        base = dict(repos_dir=self.repos, state_dir=self.tmp / "state", work_dir=self.tmp / "work", public_key=self.tmp / "keys/public.pem",
                    targets=["trixie"], private_key=self.tmp / "keys/private.pem", transport=self.transport, dispatch_enabled=True,
                    resolve_upstream=lambda d: self.upstream[d.name], fetch_source=self.fetch, preflight=self.preflight,
                    final_gate=lambda b, body, rec: [Result("PKG-010", "PASS", "trixie", "ok")], snapshot_provider=lambda t: FakeSnap(),
                    clock=lambda: self.clock)
        base.update(kw)
        return WeeklyConfig(**base)

    def run(self, **kw):
        return run_weekly(self.cfg(**kw))

    def store(self):
        return Store(self.tmp / "state" / "state")


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def states(rep):
    return {e["repo"]: e["state"] for e in rep.entries if e.get("repo")}


# ---------------- discovery / enrollment ----------------
def test_new_valid_repo_is_picked_up_without_any_orchestrator_change_and_invalid_ones_are_not(w):
    w.add_repo("pkg-alpha")
    (w.repos / "pkg-empty").mkdir()
    w.add_repo("pkg-nowatch", watch=False)
    w.add_repo("pkg-noflow", workflow=False)
    rep = w.run()
    assert states(rep) == {"pkg-alpha": "DISPATCHED"}
    assert set(rep.not_enrolled) == {"pkg-empty", "pkg-nowatch", "pkg-noflow"} and w.calls == ["pkg-alpha"]
    w.add_repo("pkg-brandnew")                                                    # appears next week: nothing in the code names it
    rep2 = w.run()
    assert states(rep2).get("pkg-brandnew") == "DISPATCHED"


def test_disabled_by_the_packaging_itself_is_honoured(w):
    repo = w.add_repo("pkg-off")
    (repo / "debian/menta-ci.toml").write_text("schema_version = 1\nenabled = false\n")
    synth.git(repo, "add", "-A"); synth.git(repo, "commit", "-q", "-m", "off")
    rep = w.run()
    assert "disabled" in rep.not_enrolled["pkg-off"][0] and not w.calls


# ---------------- decisions ----------------
def test_no_upstream_update_means_no_build_and_no_dispatch(w):
    w.add_repo("pkg-alpha", upstream="up-to-date")
    rep = w.run()
    assert rep.entries == [] and not w.calls and not w.transport.dispatch_log


def test_unresolved_upstream_is_a_review_entry_not_a_dispatch(w):
    w.add_repo("pkg-alpha", upstream="malformed-watch")
    rep = w.run()
    assert states(rep) == {"pkg-alpha": "REVIEW"} and not w.calls and not w.transport.dispatch_log


def test_dry_run_authorizes_but_never_dispatches(w):
    w.add_repo("pkg-alpha")
    rep = w.run(dispatch_enabled=False)
    assert states(rep) == {"pkg-alpha": "AUTHORIZED"} and not w.transport.dispatch_log
    assert w.store().all()[0]["state"] == "AUTHORIZED"


def test_failed_or_inconclusive_preflight_never_authorizes_or_dispatches(w):
    for i, st in enumerate(("FAIL", "REVIEW", "INFRA_ERROR", "BLOCKED_DEPENDENCY")):
        w.add_repo(f"pkg-p{i}")
        w.preflight_state[f"pkg-p{i}"] = st
    w.add_repo("pkg-incomplete")
    w.preflight_results["pkg-incomplete"] = GOOD[:2]                                  # gates missing => not a pass
    w.add_repo("pkg-reviewres")
    w.preflight_results["pkg-reviewres"] = [*GOOD, Result("PKG-004", "REVIEW", "t", "x", {"a": 1}, expected="e", actual="a", reproduction="r")]
    rep = w.run()
    got = states(rep)
    assert got["pkg-p0"] == "FAIL" and got["pkg-p1"] == "REVIEW" and got["pkg-p2"] == "INFRA_ERROR" and got["pkg-p3"] == "BLOCKED_DEPENDENCY"
    assert got["pkg-incomplete"] == "REVIEW" and got["pkg-reviewres"] == "REVIEW"
    assert not w.transport.dispatch_log
    assert not list((w.tmp / "state" / "authorizations").glob("*.json"))          # not even an authorization record exists


def test_missing_signing_key_means_nothing_is_authorized(w):
    w.add_repo("pkg-alpha")
    rep = w.run(private_key=None)
    assert states(rep) == {"pkg-alpha": "REVIEW"} and not w.transport.dispatch_log


# ---------------- failure/packaging-change cycle ----------------
def test_deterministic_failure_is_not_retried_until_the_packaging_changes(w):
    w.add_repo("pkg-alpha")
    w.preflight_state["pkg-alpha"] = "FAIL"
    assert states(w.run()) == {"pkg-alpha": "FAIL"} and w.calls == ["pkg-alpha"]
    rep = w.run()                                                                       # next week: same inputs
    assert [e["state"] for e in rep.entries if e.get("repo") == "pkg-alpha"] == ["SKIPPED"] and w.calls == ["pkg-alpha"]    # no second preflight
    w.commit_change("pkg-alpha")
    w.preflight_state["pkg-alpha"] = "BUILT"
    w.upstream["pkg-alpha"] = Upstream("up-to-date", "2.0", "2.0")                      # upstream did NOT move
    rep3 = w.run()
    assert states(rep3) == {"pkg-alpha": "DISPATCHED"} and w.calls == ["pkg-alpha"] * 2    # a fixed packaging commit alone re-runs validation


def test_review_held_by_environment_is_retried_only_when_the_archive_changes(w):
    w.add_repo("pkg-alpha")
    w.preflight_state["pkg-alpha"] = "BLOCKED_DEPENDENCY"
    w.run()
    assert [e["state"] for e in w.run().entries if e.get("repo") == "pkg-alpha"] == ["SKIPPED"]
    class Snap2(FakeSnap):
        def digest(self): return "9" * 64
    w.preflight_state["pkg-alpha"] = "BUILT"
    rep = w.run(snapshot_provider=lambda t: Snap2())
    assert states(rep) == {"pkg-alpha": "DISPATCHED"}


# ---------------- idempotence / duplicates ----------------
def test_rerunning_the_same_week_never_dispatches_twice(w):
    w.add_repo("pkg-alpha")
    w.run(dispatch_enabled=True, transport=MockTransport(None, w.tmp / "runs", auto_complete=False, base_time=NOW.strftime(au.FMT)))
    again = w.run(dispatch_enabled=True, transport=MockTransport(None, w.tmp / "runs2", auto_complete=False, base_time=NOW.strftime(au.FMT)))
    assert [e["state"] for e in again.entries if e.get("repo") == "pkg-alpha"] == ["SKIPPED"]
    assert len(w.store().all()) == 1 and len(w.store().all()[0]["dispatches"]) == 1


def test_full_cycle_dispatch_then_reconcile_verifies_and_next_week_skips(w):
    w.add_repo("pkg-alpha")
    rep = w.run()
    cid = next(iter(w.store().all()))["candidate_id"]
    assert rep.reconciled[cid]["state"] == "VERIFIED"
    assert [e["state"] for e in w.run().entries if e.get("repo") == "pkg-alpha"] == ["SKIPPED"]


def test_a_missed_run_is_recoverable_because_state_lives_outside_the_run(w):
    w.add_repo("pkg-alpha")
    w.run(transport=MockTransport(None, w.tmp / "r", auto_complete=False, base_time=NOW.strftime(au.FMT)))          # dispatched; the run is never reconciled (runner delayed)
    w.clock = NOW + dt.timedelta(minutes=45)
    t2 = MockTransport(w._worker, w.tmp / "r2", base_time=NOW.strftime(au.FMT))
    # the worker finished meanwhile: re-create its run under the same correlation name, then a *later* run just reconciles
    cid = w.store().all()[0]["candidate_id"]
    from menta_ci.reconcile import run_name
    d = w.tmp / "late"; d.mkdir()
    w._worker("x", {"authorization_id": w.store().all()[0]["authorization_id"]}, d)
    t2.inject_run("menta-linux/pkg-alpha", "build.yml", run_name(cid), d)
    t2.runs[next(iter(t2.runs))]["created"] = (NOW + dt.timedelta(minutes=10)).strftime(au.FMT)
    rep = w.run(transport=t2)
    assert rep.reconciled[cid]["state"] == "VERIFIED"


# ---------------- independence ----------------
def test_an_unrelated_failure_or_crash_does_not_block_other_packages(w):
    for n in ("pkg-a", "pkg-b", "pkg-c", "pkg-d"):
        w.add_repo(n)
    w.preflight_state["pkg-a"] = "FAIL"
    w.preflight_raises.add("pkg-b")
    rep = w.run()
    got = states(rep)
    assert got == {"pkg-a": "FAIL", "pkg-b": "INFRA_ERROR", "pkg-c": "DISPATCHED", "pkg-d": "DISPATCHED"}
    assert "sbuild exploded" in next(e["reason"] for e in rep.entries if e["repo"] == "pkg-b")


def test_dependents_are_blocked_by_a_failed_prerequisite_but_independents_proceed(w):
    w.add_repo("pkg-lib", source="lib", provides="libx-dev")
    w.add_repo("pkg-app", source="app", build_depends="debhelper-compat (= 13), libx-dev")
    w.add_repo("pkg-other", source="other")
    w.preflight_state["pkg-lib"] = "FAIL"
    got = states(w.run())
    assert got == {"pkg-lib": "FAIL", "pkg-app": "BLOCKED_DEPENDENCY", "pkg-other": "DISPATCHED"} and "pkg-app" not in w.calls


def test_dependents_wait_for_an_in_flight_prerequisite_then_proceed_next_run(w):
    w.add_repo("pkg-lib", source="lib", provides="libx-dev")
    w.add_repo("pkg-app", source="app", build_depends="debhelper-compat (= 13), libx-dev")
    first = w.run(transport=MockTransport(None, w.tmp / "r", auto_complete=False, base_time=NOW.strftime(au.FMT)))
    assert states(first) == {"pkg-lib": "DISPATCHED", "pkg-app": "DEFERRED"} and "pkg-app" not in w.calls
    # the prerequisite finishes (verified); the next run builds the dependent
    lib = w.store().all()[0]
    w.store().transition(lib["candidate_id"], "BUILT", "x"); w.store().transition(lib["candidate_id"], "VERIFIED", "x")
    second = w.run()
    assert states(second).get("pkg-app") == "DISPATCHED" and "pkg-app" in w.calls


def test_dependency_cycles_are_held_not_weakened(w):
    w.add_repo("pkg-a", source="a", build_depends="debhelper-compat (= 13), libb-dev", provides="liba-dev")
    w.add_repo("pkg-b", source="b", build_depends="debhelper-compat (= 13), liba-dev", provides="libb-dev")
    w.add_repo("pkg-c", source="c")
    rep = w.run()
    assert any(e.get("kind") == "cycle" for e in rep.entries) and states(rep).get("pkg-c") == "DISPATCHED"


# ---------------- source integrity ----------------
def test_changed_upstream_asset_under_an_existing_version_is_quarantined(w):
    w.add_repo("pkg-alpha")
    w.run()
    w.tarballs[("pkg-alpha", "2.0")] = b"silently replaced upstream asset"
    w.commit_change("pkg-alpha")                                                        # even with a new packaging commit
    rep = w.run()
    e = next(x for x in rep.entries if x.get("repo") == "pkg-alpha")
    assert e["state"] == "REVIEW" and "quarantined" in e["reason"] and len(w.transport.dispatch_log) == 1


def test_authorization_binds_the_exact_inputs_that_were_validated(w):
    w.add_repo("pkg-alpha")
    w.run()
    rec = w.store().all()[0]
    body = au.AuthorizationStore(w.tmp / "state" / "authorizations").get(rec["authorization_id"])["body"]
    repo = w.repos / "pkg-alpha"
    assert body["candidate"]["packaging_commit"] == synth.git(repo, "rev-parse", "HEAD").strip()
    assert body["candidate"]["source_sha256"] == hashlib.sha256(b"pkg-alpha-2.0").hexdigest() == body["source"]["sha256"]
    assert body["repository"] == "menta-linux/pkg-alpha" and body["workflow"] == "build.yml" and body["dependency_snapshot"]["archive_digest"] == "d" * 64


# ---------------- read-only organization clone ----------------
def test_clone_pins_the_inspected_commit_and_never_leaks_the_token(tmp_path):
    import subprocess
    from menta_ci import discovery
    origin = tmp_path / "origin.git"
    work = synth.make_pkg_repo(tmp_path / "work")
    subprocess.run(["git", "clone", "--bare", "-q", str(work), str(origin)], check=True)
    sha = synth.git(work, "rev-parse", "HEAD").strip()
    (work / "debian/rules").write_text((work / "debian/rules").read_text() + "# newer\n")
    synth.git(work, "add", "-A"); synth.git(work, "commit", "-q", "-m", "moved on")
    subprocess.run(["git", "-C", str(work), "push", "-q", str(origin), "HEAD:refs/heads/main"], check=True)
    subprocess.run(["git", "-C", str(origin), "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    cloned = discovery.clone_repos([{"name": "pkg-x", "clone_url": f"file://{origin}", "branch": "main", "sha": sha}], tmp_path / "out", token="s3cr3t-token")
    assert synth.git(cloned[0], "rev-parse", "HEAD").strip() == sha                       # pinned to what was listed, not to the moved branch
    assert "s3cr3t-token" not in (cloned[0] / ".git/config").read_text()
    assert "s3cr3t-token" not in subprocess.run(["git", "-C", str(cloned[0]), "remote", "-v"], capture_output=True, text=True).stdout


def test_weekly_cli_refuses_remote_discovery_without_the_explicit_flag(tmp_path, capsys):
    from menta_ci import cli, authorization as au
    priv, _ = au.generate_keypair(); au.write_keypair(priv, tmp_path / "k")
    rc = cli.main(["weekly", "--state", str(tmp_path / "s"), "--work", str(tmp_path / "w"), "--public-key", str(tmp_path / "k/public.pem"), "--target", "trixie"])
    assert rc == 2 and "--allow-remote" in capsys.readouterr().err


def test_a_transient_failure_of_the_same_work_is_retried_and_the_budget_runs_out(w):
    w.add_repo("pkg-alpha")
    bad = MockTransport(None, w.tmp / "r", fail_dispatch=True, base_time=NOW.strftime(au.FMT))
    for n in (1, 2, 3):
        w.run(transport=bad)
        assert w.store().all()[0]["state"] == "INFRA_ERROR", n
        assert sum(1 for h in w.store().all()[0]["history"] if h["to"] == "INFRA_ERROR") == n
    rep = w.run(transport=bad)                                                  # the third failure used the budget up: a human is told, nothing spins
    assert [e["state"] for e in rep.entries if e.get("repo") == "pkg-alpha"] == ["SKIPPED"] and "budget exhausted" in rep.entries[0]["reason"]


def test_a_worker_that_refused_is_retried_like_an_infrastructure_error(w):
    w.add_repo("pkg-alpha")
    w.run(transport=MockTransport(None, w.tmp / "r", auto_complete=False, base_time=NOW.strftime(au.FMT)))
    cid = next(iter(w.store().all()))["candidate_id"]
    w.store().transition(cid, "FAIL", "worker build failed: REFUSED", expect="DISPATCHED")
    rep = w.run()
    assert [e["state"] for e in rep.entries if e.get("repo") == "pkg-alpha"] == ["DISPATCHED"] or w.store().get(cid)["state"] in ("VERIFIED", "DISPATCHED")


def test_a_held_version_that_upstream_has_moved_past_is_not_retried(w):
    w.add_repo("pkg-alpha", latest="2.0")
    w.preflight_state["pkg-alpha"] = "FAIL"
    assert [e["state"] for e in w.run().entries if e.get("repo") == "pkg-alpha"] == ["FAIL"]          # 2.0 fails and is held
    w.upstream["pkg-alpha"] = Upstream("newer", "1.0", "3.0", "https://example.org/x.tar.xz")          # upstream moves on
    w.preflight_state["pkg-alpha"] = "BUILT"
    rep = w.run()
    assert [e["upstream"] for e in rep.entries if e.get("repo") == "pkg-alpha"] == ["3.0"]            # only 3.0 is worked on; held 2.0 is dropped
