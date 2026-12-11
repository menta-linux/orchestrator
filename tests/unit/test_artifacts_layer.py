import hashlib
import json
import subprocess
import threading
from pathlib import Path

import pytest

from menta_ci.artifacts_layer import ArtifactError, ArtifactStore, Conflict, manifest_from_bundle, merge, snapshot_id
from menta_ci.results import Result

OK = lambda snap: [Result("REPO-001", "PASS", "t", "ok")]


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def build(source, version, target="trixie", pkgs=None, tag=None):
    bid = "sha256:" + sha(f"{source}-{version}-{target}-{tag}")
    pkgs = pkgs or [source]
    return {"schema_version": 1, "build_id": bid, "authorization_id": sha("auth" + bid), "source_package": source, "upstream_version": version.split("-")[0],
            "version": version, "target": target, "build_environment": f"{target}-native" if target == "trixie" else "sid", "architecture": "amd64",
            "packaging_commit": "c" * 40, "source_sha256": sha("src" + bid),
            "packages": [{"package": p, "version": version, "architecture": "amd64", "source": source, "build_id": bid, "file": f"{p}_{version}_amd64.deb", "size": 10,
                          "sha256": sha(p + version + str(tag)), "uri": f"https://example/{p}_{version}.deb"} for p in pkgs],
            "evidence": [], "dependencies": {"build_backports": [], "runtime_backports": []}}


@pytest.fixture
def st(tmp_path):
    return ArtifactStore(tmp_path / "artifacts")


def add(st, b, validator=OK, **kw):
    st.ingest_build(b)
    return st.accept(b["build_id"], validator, **kw)


def names(st, channel):
    s = st.snapshot(st.channels()["channels"][channel]["snapshot"])
    return {} if s is None else {p["package"]: p["version"] for p in s["packages"]}


# ---------------- routing ----------------
def test_trixie_builds_feed_staging_and_sid_builds_feed_unstable_stable_never_moves(st):
    add(st, build("alpha", "1.0-1menta1~deb13"))
    add(st, build("beta", "2.0-1menta1", target="sid"))
    c = st.channels()
    assert c["channels"]["staging"]["snapshot"] and c["channels"]["unstable"]["snapshot"] and c["channels"]["stable"]["snapshot"] is None
    assert names(st, "staging") == {"alpha": "1.0-1menta1~deb13"} and names(st, "unstable") == {"beta": "2.0-1menta1"}     # no cross-contamination
    assert c["generation"] == 2 and [h["channel"] for h in st.history()] == ["staging", "unstable"]


def test_failed_or_inconclusive_candidates_leave_every_pointer_unchanged(st):
    add(st, build("alpha", "1.0-1"))
    before = st.channels()
    for status in ("FAIL", "REVIEW", "INFRA_ERROR"):
        b = build("beta", f"1.0-{status}")
        st.ingest_build(b)
        with pytest.raises(ArtifactError, match="rejected"):
            st.accept(b["build_id"], lambda s, status=status: [Result("REPO-001", status, "t", "no", {"a": 1}, expected="e", actual="a", reproduction="r")])
    assert st.channels() == before and not [p for p in (st.root / "snapshots").glob("*.json") if "beta" in p.read_text()]


def test_accepting_the_same_build_twice_is_a_no_op(st):
    b = build("alpha", "1.0-1")
    r1 = add(st, b)
    r2 = st.accept(b["build_id"], OK)
    assert r1["changed"] and not r2["changed"] and st.channels()["generation"] == 1 and len(st.history()) == 1


# ---------------- complete snapshots ----------------
def test_replacing_one_source_preserves_unrelated_packages_and_drops_obsolete_binaries(st):
    add(st, build("lib", "1.0-1", pkgs=["libx1", "libx-dev", "libx-old-helper"]))
    add(st, build("app", "5.0-1", pkgs=["app", "app-common"]))
    add(st, build("lib", "1.1-1", pkgs=["libx1", "libx-dev"]))
    assert names(st, "staging") == {"app": "5.0-1", "app-common": "5.0-1", "libx1": "1.1-1", "libx-dev": "1.1-1"}       # obsolete helper gone, app untouched
    snap = st.snapshot(st.channels()["channels"]["staging"]["snapshot"])
    assert snap["sources"] == {"app": {"version": "5.0-1", "build_id": snap["sources"]["app"]["build_id"]}, "lib": snap["sources"]["lib"]} and snap["sources"]["lib"]["version"] == "1.1-1"


def test_a_deliberate_transition_can_retain_an_old_binary(st):
    add(st, build("lib", "1.0-1", pkgs=["libx1", "libx-dev"]))
    add(st, build("lib", "2.0-1", pkgs=["libx2", "libx-dev"]), retain=frozenset({"libx1"}))
    assert set(names(st, "staging")) == {"libx1", "libx2", "libx-dev"} and names(st, "staging")["libx1"] == "1.0-1"


def test_a_binary_cannot_silently_change_source_and_versions_never_go_backwards(st):
    add(st, build("lib", "1.0-1", pkgs=["shared"]))
    b = build("other", "1.0-1", pkgs=["shared"])
    st.ingest_build(b)
    with pytest.raises(ArtifactError, match="already provided by source lib"):
        st.accept(b["build_id"], OK)
    d = build("lib", "0.9-1", pkgs=["shared"])
    st.ingest_build(d)
    with pytest.raises(ArtifactError, match="downgrade"):
        st.accept(d["build_id"], OK)


def test_same_version_with_different_bytes_is_refused(st):
    add(st, build("lib", "1.0-1", tag="a"))
    b = build("lib", "1.0-1", tag="b")
    st.ingest_build(b)
    with pytest.raises(ArtifactError, match="different bytes under an existing version"):
        st.accept(b["build_id"], OK)


def test_the_validator_sees_the_exact_candidate_snapshot(st):
    seen = []
    add(st, build("alpha", "1.0-1"), lambda s: seen.append(sorted(p["package"] for p in s["packages"])) or [])
    add(st, build("beta", "1.0-1"), lambda s: seen.append(sorted(p["package"] for p in s["packages"])) or [])
    assert seen == [["alpha"], ["alpha", "beta"]]


# ---------------- concurrency ----------------
def test_concurrent_acceptances_never_lose_an_update(st, tmp_path):
    builds = [build(f"src{i}", "1.0-1") for i in range(8)]
    for b in builds:
        st.ingest_build(b)
    errs = []

    def go(b):
        try:
            ArtifactStore(st.root).accept(b["build_id"], OK, retries=40)
        except Exception as e:                                   # noqa: BLE001
            errs.append(e)
    ts = [threading.Thread(target=go, args=(b,)) for b in builds]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert not errs, errs
    assert sorted(names(st, "staging")) == sorted(f"src{i}" for i in range(8))                       # all eight survived
    assert st.channels()["generation"] == 8 and len({h["to"] for h in st.history()}) == 8


def test_a_stale_pointer_is_rebased_and_revalidated_not_overwritten(st):
    add(st, build("alpha", "1.0-1"))
    b = build("beta", "1.0-1")
    st.ingest_build(b)
    calls = []

    def validator(snap):
        calls.append(sorted(p["package"] for p in snap["packages"]))
        if len(calls) == 1:                                       # while we validate, another job moves the channel
            ArtifactStore(st.root).ingest_build(build("gamma", "1.0-1"))
            ArtifactStore(st.root).accept(build("gamma", "1.0-1")["build_id"], OK)
        return []
    st.accept(b["build_id"], validator)
    assert calls == [["alpha", "beta"], ["alpha", "beta", "gamma"]] and set(names(st, "staging")) == {"alpha", "beta", "gamma"}


# ---------------- promotion ----------------
def staged(st):
    ids = []
    for n, v in (("alpha", "1.0-1"), ("alpha", "1.1-1"), ("alpha", "1.2-1")):
        add(st, build(n, v))
        ids.append(st.channels()["channels"]["staging"]["snapshot"])
    return ids


def test_stable_never_moves_automatically_and_an_older_tested_snapshot_can_be_promoted_after_staging_advanced(st):
    a, b, c = staged(st)
    assert st.channels()["channels"]["stable"]["snapshot"] is None
    r = st.promote(a, actor="owner", evidence="smoke test on the daily driver")
    assert r["changed"] and st.channels()["channels"]["stable"]["snapshot"] == a and st.channels()["channels"]["staging"]["snapshot"] == c
    assert names(st, "stable") == {"alpha": "1.0-1"}                                                    # exactly A, not the latest
    assert st.snapshot(a) == json.loads((st.root / "snapshots" / f"{a}.json").read_text())             # same stored bytes: no rebuild
    last = st.history()[-1]
    assert (last["kind"], last["actor"], last["from"], last["to"], last["evidence"]) == ("promote", "owner", None, a, "smoke test on the daily driver")


def test_promotion_guards(st):
    a, b, c = staged(st)
    with pytest.raises(ArtifactError, match="actor and a reference"):
        st.promote(a, actor="", evidence="")
    with pytest.raises(ArtifactError, match="only `stable`"):
        st.promote(a, "o", "e", channel="staging")
    with pytest.raises(ArtifactError, match="unknown or corrupt"):
        st.promote("s-0123456789abcdef", "o", "e")
    st.promote(b, "o", "e")
    with pytest.raises(ArtifactError, match="downgrade"):
        st.promote(a, "o", "e")                                                                         # 1.0 over 1.1 is refused
    assert st.promote(b, "o", "e")["changed"] is False                                                  # idempotent
    add(st, build("beta", "2.0-1", target="sid"))
    sid_snap = st.channels()["channels"]["unstable"]["snapshot"]
    with pytest.raises(ArtifactError, match="never be promoted|never accepted into staging"):
        st.promote(sid_snap, "o", "e")


def test_only_a_snapshot_that_ran_in_staging_can_be_promoted(st):
    staged(st)
    cand = merge(None, build("ghost", "1.0-1"))
    cand["snapshot_id"] = snapshot_id(cand)
    (st.root / "snapshots" / f"{cand['snapshot_id']}.json").write_text(json.dumps(cand))
    with pytest.raises(ArtifactError, match="never accepted into staging"):
        st.promote(cand["snapshot_id"], "o", "e")


def test_dry_run_changes_nothing(st):
    a, *_ = staged(st)
    plan = st.promote(a, "o", "e", dry_run=True)
    assert plan["dry_run"] and plan["to"] == a and st.channels()["channels"]["stable"]["snapshot"] is None and len(st.history()) == 3


# ---------------- verification / immutability ----------------
def test_tampered_missing_and_inconsistent_snapshots_are_detected(st):
    add(st, build("alpha", "1.0-1"))
    sid = st.channels()["channels"]["staging"]["snapshot"]
    assert st.verify_snapshot(sid) == []
    assert st.verify_snapshot(sid, check_files=lambda p: False)[0].endswith("is missing or its digest differs")
    path = st.root / "snapshots" / f"{sid}.json"
    path.chmod(0o644)
    doc = json.loads(path.read_text()); doc["packages"][0]["sha256"] = sha("evil"); path.write_text(json.dumps(doc))
    problems = st.verify_snapshot(sid)
    assert any("tampered" in p for p in problems) and any("not in its build manifest" in p for p in problems)
    (st.root / "builds").joinpath(f"{doc['packages'][0]['build_id'].split(':')[-1]}.json").chmod(0o644)
    (st.root / "builds").joinpath(f"{doc['packages'][0]['build_id'].split(':')[-1]}.json").unlink()
    assert any("is missing" in p for p in st.verify_snapshot(sid))


def test_builds_and_snapshots_are_write_once(st):
    b = build("alpha", "1.0-1")
    st.ingest_build(b); st.ingest_build(b)
    changed = {**b, "version": "9.9"}
    with pytest.raises(ArtifactError, match="immutable"):
        st.ingest_build(changed)
    with pytest.raises(Exception):
        st.ingest_build({**b, "target": "bookworm"})                                                    # schema-checked


def test_a_package_record_must_belong_to_its_build(st):
    b = build("alpha", "1.0-1")
    b["packages"][0]["source"] = "someone-else"
    with pytest.raises(ArtifactError, match="does not belong"):
        st.ingest_build(b)


# ---------------- deployment bookkeeping + status page ----------------
def test_desired_versus_deployed_and_stale_publications(st, tmp_path):
    assert st.state()["pending"] is False and st.state()["deployed_generation"] == -1
    add(st, build("alpha", "1.0-1"))
    s = st.state()
    assert s["pending"] and s["desired_generation"] == 1 and s["channels_pending"] == ["staging"]
    st.mark_deployed(1)
    assert not st.state()["pending"]
    add(st, build("beta", "1.0-1"))
    with pytest.raises(ArtifactError, match="stale publication"):
        st.mark_deployed(0)
    with pytest.raises(ArtifactError, match="only the current generation"):
        st.mark_deployed(1)
    with pytest.raises(ArtifactError, match="does not exist"):
        st.mark_deployed(99)
    assert st.state()["pending"]


def test_status_page_is_derived_from_the_manifests_only(st, tmp_path):
    add(st, build("zz-never-heard-of-it", "7.7-1", pkgs=["zz-bin"]))
    st.render_status(tmp_path / "site")
    html = (tmp_path / "site/index.html").read_text()
    data = json.loads((tmp_path / "site/packages.json").read_text())
    assert "zz-bin" in html and "deployment pending" in html and data["channels"]["staging"]["packages"] == {"zz-bin:amd64": "7.7-1"}
    assert data["channels"]["stable"]["snapshot"] is None


# ---------------- from a real bundle ----------------
def test_manifest_from_real_debs_uses_control_data_and_skips_debug_packages(tmp_path):
    for n, extra in (("pkg-a", ""), ("pkg-a-dbgsym", "")):
        root = tmp_path / n
        (root / "DEBIAN").mkdir(parents=True)
        (root / "DEBIAN/control").write_text(f"Package: {n}\nSource: srcpkg\nVersion: 2.0-1menta1\nArchitecture: amd64\nMaintainer: T <t@e.org>\nDescription: t\n")
        subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(root), str(tmp_path / f"weird-name-{n}.deb")], check=True, capture_output=True)
    body = {"candidate_id": "sha256:" + "1" * 64, "version": "2.0-1menta1", "build_environment": "trixie-native",
            "candidate": {"source_package": "srcpkg", "upstream_version": "2.0", "target": "trixie", "architecture": "amd64", "packaging_commit": "c" * 40, "source_sha256": "a" * 64}}
    bundle = tmp_path / "bundle"; bundle.mkdir()
    for f in tmp_path.glob("*.deb"):
        f.rename(bundle / f.name)
    m = manifest_from_bundle(bundle, body, "9" * 64, [Result("DEP-004", "INFO", "t", "x", {"runtime_backports": ["debhelper"]})], lambda p: f"file://{p}")
    assert [p["package"] for p in m["packages"]] == ["pkg-a"] and m["packages"][0]["source"] == "srcpkg" and m["dependencies"]["runtime_backports"] == ["debhelper"]
    s = ArtifactStore(tmp_path / "art")
    s.ingest_build(m)
    assert s.accept(m["build_id"], OK)["channel"] == "staging"


def test_a_sid_snapshot_is_refused_for_stable_even_if_history_wrongly_claims_it_ran_in_staging(st):
    """Isolates the base rule from the 'must have run in staging' rule: the two are independent protections."""
    add(st, build("beta", "2.0-1", target="sid"))
    sid_snap = st.channels()["channels"]["unstable"]["snapshot"]
    with open(st.root / "history.jsonl", "a") as f:
        f.write(json.dumps({"generation": 99, "channel": "staging", "from": None, "to": sid_snap, "actor": "x", "kind": "accept", "at": "2026-12-01T00:00:00Z"}) + "\n")
    with pytest.raises(ArtifactError, match="Debian-Stable based"):
        st.promote(sid_snap, "o", "e")


def test_an_unaccepted_manifest_may_be_replaced_and_a_failed_accept_leaves_nothing(tmp_path):
    from menta_ci.artifacts_layer import ArtifactStore
    store = ArtifactStore(tmp_path)
    bid = "sha256:" + "5" * 64
    m = {"schema_version": 1, "build_id": bid, "authorization_id": "a" * 64, "source_package": "s", "upstream_version": "1", "version": "1-1~deb13", "target": "trixie",
         "build_environment": "trixie-native", "architecture": "amd64", "packaging_commit": "c" * 40, "source_sha256": "d" * 64,
         "packages": [{"package": "p", "version": "1-1~deb13", "architecture": "all", "source": "s", "build_id": bid, "file": "p.deb", "size": 1, "sha256": "e" * 64, "uri": "https://x/p~deb13"}],
         "evidence": [], "dependencies": {"build_backports": [], "runtime_backports": []}}
    store.ingest_build(m)
    m2 = {**m, "packages": [{**m["packages"][0], "uri": "https://x/p.deb13"}]}
    store.ingest_build(m2)                                      # nothing accepted it: the corrected manifest replaces the stale one
    assert json.loads((tmp_path / "builds" / ("5" * 64 + ".json")).read_text())["packages"][0]["uri"] == "https://x/p.deb13"
    with pytest.raises(ArtifactError, match="immutable"):
        store.ingest_build({**m2, "version": "9.9"})              # identity and content stay write-once even before acceptance
    store.discard_unaccepted(bid)
    assert not (tmp_path / "builds" / ("5" * 64 + ".json")).exists()


def test_retiring_a_source_drops_only_its_packages_logs_it_and_never_touches_stable(st):
    add(st, build("alpha", "1.0-1"))
    add(st, build("beta", "1.0-1"))
    before = st.channels()["channels"]["staging"]["snapshot"]
    r = st.retire(["alpha"], "staging", "owner", "no longer shipped")
    assert r["changed"] and names(st, "staging") and all(p["source"] != "alpha" for p in st.snapshot(r["snapshot"])["packages"])
    assert any(p["source"] == "beta" for p in st.snapshot(r["snapshot"])["packages"])
    assert st.snapshot(before) and st.history()[-1]["kind"] == "retire" and st.verify_snapshot(r["snapshot"]) == []
    assert st.retire(["alpha"], "staging", "owner", "again")["changed"] is False
    st.promote(r["snapshot"], "owner", "evidence")                       # the retired state reaches stable only through promotion
    with pytest.raises(ArtifactError):
        st.retire(["beta"], "stable", "owner", "no")


def test_the_ubuntu_channel_stays_out_of_channels_json_until_it_holds_a_build(st):
    import json as _json
    raw = lambda: _json.loads((st.root / "channels.json").read_text())["channels"]
    add(st, build("alpha", "1.0-1"))
    assert "resolute" not in raw()                                          # older pinned tools reject unknown channels
    b = build("alpha", "1.0-1~ubuntu26.04", target="resolute", tag="u")
    b["build_environment"] = "resolute"
    add(st, b)
    assert raw()["resolute"]["snapshot"] and names(st, "resolute") == {"alpha": "1.0-1~ubuntu26.04"}
    assert names(st, "staging") == {"alpha": "1.0-1"}
    with pytest.raises(ArtifactError):                                      # never promotable into Debian stable
        st.promote(raw()["resolute"]["snapshot"], "owner", "evidence")
