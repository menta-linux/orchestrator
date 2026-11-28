import datetime as dt
import json
import threading

import pytest

from menta_ci import authorization as au
from menta_ci.results import Result
from menta_ci.store import StateError, Store, dedupe_key

NOW = dt.datetime(2026, 12, 1, 9, 0, 0, tzinfo=dt.timezone.utc)
CAND = dict(schema_version=1, source_package="zz", upstream_version="2.0", source_sha256="a" * 64, packaging_commit="c" * 40,
            target="trixie", architecture="amd64", environment_digest="e" * 64, policy_digest="b" * 64)
CID = "sha256:" + "1" * 64
GOOD = [Result(r, "PASS", "trixie", "ok") for r in ("BLD-001", *au.REQUIRED_RULES)]
SRC = {"url": "https://example.org/zz-2.0.tar.xz", "sha256": "a" * 64, "filename": "zz-2.0.tar.xz"}
DEPS = {"archive_digest": "d" * 64, "pool": []}


def issue(priv, results=GOOD, now=NOW, **kw):
    args = dict(repository="menta-linux/pkg-zz", workflow="build.yml", candidate=CAND, candidate_id=CID, build_environment="trixie-native",
                version="2.0-1menta1~deb13", source=SRC, dependency_snapshot=DEPS, results=results, now=now)
    args.update(kw)
    return au.issue(priv, **args)


@pytest.fixture
def keys():
    return au.generate_keypair()


# ---------------- authorization ----------------
def test_valid_authorization_verifies_and_binds_every_input(keys):
    priv, pub = keys
    rec = issue(priv)
    exp = au.Expectation("menta-linux/pkg-zz", "build.yml", "c" * 40, "a" * 64, "b" * 64, "trixie", "amd64", CID, "trixie-native")
    assert au.verify(rec, pub, NOW + dt.timedelta(hours=1), exp)["version"] == "2.0-1menta1~deb13"


@pytest.mark.parametrize("field,value,code", [
    ("repository", "menta-linux/pkg-evil", "MISMATCH"), ("packaging_commit", "d" * 40, "MISMATCH"), ("source_sha256", "0" * 64, "MISMATCH"),
    ("policy_digest", "0" * 64, "MISMATCH"), ("target", "sid", "MISMATCH"), ("architecture", "arm64", "MISMATCH"),
    ("candidate_id", "sha256:" + "2" * 64, "MISMATCH"), ("build_environment", "sid", "MISMATCH"), ("workflow", "other.yml", "MISMATCH")])
def test_every_bound_input_is_checked_against_what_the_worker_actually_has(keys, field, value, code):
    priv, pub = keys
    with pytest.raises(au.AuthorizationError) as e:
        au.verify(issue(priv), pub, NOW, au.Expectation(**{field: value}))
    assert e.value.code == code and field in str(e.value)


def test_tampering_forged_keys_expiry_and_malformed_records_are_rejected(keys):
    priv, pub = keys
    rec = issue(priv)
    t = json.loads(json.dumps(rec)); t["body"]["candidate"]["packaging_commit"] = "d" * 40
    with pytest.raises(au.AuthorizationError) as e: au.verify(t, pub, NOW)
    assert e.value.code == "ID"
    t2 = json.loads(json.dumps(rec)); t2["body"]["candidate"]["packaging_commit"] = "d" * 40
    import hashlib; from menta_ci.candidate import canonical
    t2["authorization_id"] = hashlib.sha256(canonical(t2["body"])).hexdigest()          # attacker fixes the id but cannot sign
    with pytest.raises(au.AuthorizationError) as e: au.verify(t2, pub, NOW)
    assert e.value.code == "SIGNATURE"
    other, _ = au.generate_keypair()
    with pytest.raises(au.AuthorizationError) as e: au.verify(issue(other), pub, NOW)
    assert e.value.code == "KEY"
    with pytest.raises(au.AuthorizationError) as e: au.verify(rec, pub, NOW + au.TTL + dt.timedelta(seconds=1))
    assert e.value.code == "EXPIRED"
    with pytest.raises(au.AuthorizationError) as e: au.verify(rec, pub, NOW - dt.timedelta(hours=1))
    assert e.value.code == "FUTURE"
    for junk in ({}, {"body": 1}, None):
        with pytest.raises(au.AuthorizationError) as e: au.verify(junk, pub, NOW)
        assert e.value.code == "MALFORMED"


def test_failed_inconclusive_or_incomplete_preflight_cannot_be_authorized(keys):
    priv, _ = keys
    for bad_status in ("FAIL", "REVIEW", "INFRA_ERROR"):
        with pytest.raises(au.AuthorizationError, match="PREFLIGHT"):
            issue(priv, results=[*GOOD, Result("PKG-004", bad_status, "trixie", "x", {"a": 1}, expected="e", actual="a", reproduction="r")])
    with pytest.raises(au.AuthorizationError, match="required gates did not run"):
        issue(priv, results=GOOD[:-1])                                                    # a missing test is not a pass
    with pytest.raises(au.AuthorizationError, match="required gates"):
        issue(priv, results=[Result(r, "NOT_APPLICABLE", "t", "not applicable here") for r in ("BLD-001", *au.REQUIRED_RULES)])
    # the patch gate alone may be not-applicable (package without a patch series); nothing else may
    ok = [r for r in GOOD if r.rule_id != "BLD-001"] + [Result("BLD-001", "NOT_APPLICABLE", "t", "packaging carries no quilt patch series")]
    assert issue(priv, results=ok)["body"]["preflight"]["verdict"] == "PASS"
    with pytest.raises(au.AuthorizationError, match="required gates"):
        issue(priv, results=[])


def test_malformed_inputs_fail_schema_validation_before_signing(keys):
    priv, _ = keys
    import jsonschema
    with pytest.raises(jsonschema.ValidationError):
        issue(priv, source={**SRC, "url": "http://insecure/x"})
    with pytest.raises(jsonschema.ValidationError):
        issue(priv, repository="not a repo")


def test_authorization_store_is_write_once(tmp_path, keys):
    priv, _ = keys
    st = au.AuthorizationStore(tmp_path)
    rec = issue(priv)
    p = st.put(rec)
    assert st.put(rec) == p and st.get(rec["authorization_id"]) == rec
    forged = {**rec, "signature": "AAAA"}
    with pytest.raises(au.AuthorizationError, match="IMMUTABLE"):
        st.put(forged)


# ---------------- state store ----------------
def test_store_create_is_idempotent_and_transitions_are_validated(tmp_path):
    s = Store(tmp_path)
    a = s.create(CID, CAND, "pkg-zz", "2.0-1menta1", "e" * 64)
    assert s.create(CID, CAND, "pkg-zz", "2.0-1menta1", "e" * 64) == a and len(s.all()) == 1      # duplicate discovery is a no-op
    s.transition(CID, "VALIDATING", "x", expect="DISCOVERED")
    with pytest.raises(StateError, match="illegal"):
        s.transition(CID, "DISPATCHED", "skipping gates")
    with pytest.raises(StateError, match="stale"):
        s.transition(CID, "AUTHORIZED", "x", expect="DISCOVERED")                              # another run already moved it


def test_a_candidate_is_dispatched_at_most_once(tmp_path):
    s = Store(tmp_path)
    s.create(CID, CAND, "pkg-zz", "v", "e" * 64)
    with pytest.raises(StateError, match="only an AUTHORIZED"):
        s.add_dispatch(CID, {"transport": "x"})
    s.transition(CID, "VALIDATING", "x"); s.transition(CID, "AUTHORIZED", "x")
    s.add_dispatch(CID, {"transport": "mock", "run": 1})
    with pytest.raises(StateError, match="only an AUTHORIZED"):
        s.add_dispatch(CID, {"transport": "mock", "run": 2})                                    # duplicate dispatch refused
    assert len(s.get(CID)["dispatches"]) == 1 and s.get(CID)["state"] == "DISPATCHED"


def test_concurrent_claims_have_exactly_one_winner(tmp_path):
    s = Store(tmp_path)
    s.create(CID, CAND, "pkg-zz", "v", "e" * 64)
    s.transition(CID, "VALIDATING", "x"); s.transition(CID, "AUTHORIZED", "x")
    wins, errs = [], []

    def go(i):
        try:
            s.add_dispatch(CID, {"n": i}); wins.append(i)
        except StateError as e:
            errs.append(e)
    ts = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert len(wins) == 1 and len(errs) == 7 and len(s.get(CID)["dispatches"]) == 1


def test_needs_work_policy(tmp_path):
    s = Store(tmp_path)
    env2 = "f" * 64
    assert s.needs_work(CAND, CID, "e" * 64)[0]                                               # new work
    s.create(CID, CAND, "pkg-zz", "v", "e" * 64)
    assert s.needs_work(CAND, CID, "e" * 64) == (False, "already in flight")                  # DISCOVERED counts as in flight
    s.transition(CID, "FAIL", "packaging defect")
    ok, why = s.needs_work(CAND, CID, env2)
    assert not ok and "packaging, source or policy change is required" in why                 # deterministic failure: not retried on a new archive
    assert s.needs_work({**CAND, "packaging_commit": "d" * 40}, CID, "e" * 64)[0]            # a new packaging commit re-runs validation
    cid2 = "sha256:" + "3" * 64
    c2 = {**CAND, "upstream_version": "3.0"}
    s.create(cid2, c2, "pkg-zz", "v", "e" * 64); s.transition(cid2, "BLOCKED_DEPENDENCY", "unsatisfiable")
    assert not s.needs_work(c2, cid2, "e" * 64)[0] and s.needs_work(c2, cid2, env2)[0]       # environment change retries held, not failed
    cid3 = "sha256:" + "4" * 64
    c3 = {**CAND, "upstream_version": "4.0"}
    s.create(cid3, c3, "pkg-zz", "v", "e" * 64); [s.transition(cid3, x, "x") for x in ("VALIDATING", "AUTHORIZED", "DISPATCHED", "BUILT", "VERIFIED")]
    assert s.needs_work(c3, cid3, env2) == (False, "already built and verified for these exact inputs")


def test_changed_upstream_asset_under_the_same_version_is_quarantined(tmp_path):
    s = Store(tmp_path)
    assert s.note_source("zz", "2.0", "a" * 64) == (True, "a" * 64)
    assert s.note_source("zz", "2.0", "a" * 64)[0]
    ok, first = s.note_source("zz", "2.0", "b" * 64)
    assert not ok and first == "a" * 64


def test_dedupe_key_ignores_only_the_environment():
    base = dedupe_key(CAND)
    assert dedupe_key({**CAND, "environment_digest": "0" * 64}) == base
    for k, v in (("packaging_commit", "d" * 40), ("source_sha256", "0" * 64), ("target", "sid"), ("policy_digest", "0" * 64), ("upstream_version", "9")):
        assert dedupe_key({**CAND, k: v}) != base


def test_a_killed_validation_does_not_block_its_version_forever(tmp_path):
    import datetime as dt
    from menta_ci.store import Store
    t = [dt.datetime(2026, 12, 7, 9, 0, tzinfo=dt.timezone.utc)]
    store = Store(tmp_path, clock=lambda: t[0])
    cand = {"schema_version": 1, "source_package": "p", "upstream_version": "1", "source_sha256": "a" * 64, "packaging_commit": "b" * 40, "target": "trixie",
            "architecture": "amd64", "environment_digest": "d" * 64, "policy_digest": "e" * 64}
    cid = "sha256:" + "1" * 64
    store.create(cid, cand, "pkg-p", "1", "d" * 64)
    store.transition(cid, "VALIDATING", "preflight validation", expect="DISCOVERED")
    assert store.needs_work(cand, cid, "d" * 64) == (False, "already in flight")      # a run that is still going is left alone
    t[0] += dt.timedelta(hours=7)                                                     # the run died long ago
    need, why = store.needs_work(cand, cid, "d" * 64)
    assert need and "INFRA_ERROR retry" in why and store.get(cid)["state"] == "INFRA_ERROR"


def test_a_dependency_lock_review_after_the_build_is_retried_with_a_budget(tmp_path):
    from menta_ci.store import Store
    store = Store(tmp_path)
    cand = {"schema_version": 1, "source_package": "p", "upstream_version": "1", "source_sha256": "a" * 64, "packaging_commit": "b" * 40, "target": "trixie",
            "architecture": "amd64", "environment_digest": "d" * 64, "policy_digest": "e" * 64}
    cid = "sha256:" + "8" * 64
    store.create(cid, cand, "pkg-p", "1", "d" * 64)
    for new in ("VALIDATING", "AUTHORIZED", "DISPATCHED", "BUILT"):
        store.transition(cid, new, "x")
    store.transition(cid, "REVIEW", "final verification: BLD-002 REVIEW")
    assert store.needs_work(cand, cid, "d" * 64)[0] is True                                  # same archive environment, still retried
    for _ in range(2):
        store.transition(cid, "VALIDATING", "retry", expect=store.get(cid)["state"])
        store.transition(cid, "REVIEW", "final verification: BLD-002 REVIEW")
    assert store.needs_work(cand, cid, "d" * 64)[0] is False                                 # three strikes: a human is told


def test_fail_under_an_older_rule_set_is_judged_again_once(tmp_path):
    from menta_ci import store as st
    s = st.Store(tmp_path)
    cand = {"source_package": "p", "upstream_version": "1", "source_sha256": "a", "packaging_commit": "c", "target": "trixie", "architecture": "amd64", "policy_digest": "d"}
    s.create("sha256:x", cand, "pkg-p", "1", "env")
    s.transition("sha256:x", "VALIDATING", "preflight validation")
    s.transition("sha256:x", "FAIL", "preflight FAIL")
    s.update("sha256:x", rules_revision=st.RULES_REVISION - 1)
    assert s.needs_work(cand, "sha256:x", "env")[0] is True
    s.update("sha256:x", rules_revision=st.RULES_REVISION)
    assert s.needs_work(cand, "sha256:x", "env")[0] is False
