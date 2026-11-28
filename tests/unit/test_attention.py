from menta_ci import attention


class S:
    def __init__(self, recs): self.recs = recs
    def all(self): return self.recs


def rec(repo, target, state, at, reason="because"):
    return {"repo": repo, "version": "1.0", "candidate": {"target": target}, "state": state, "history": [{"at": at, "reason": reason, "to": state}]}


def test_only_the_latest_stuck_candidate_per_repo_and_target_is_listed():
    s = S([rec("a", "trixie", "FAIL", "2026-01-01"), rec("a", "trixie", "PUBLISHED", "2026-02-01"), rec("b", "sid", "REVIEW", "2026-01-01", "why b"),
           rec("c", "sid", "DISPATCHED", "2026-01-01")])
    got = attention.collect(s)
    assert [r["repo"] for r in got] == ["b"]
    text = attention.render(got)
    assert "**b**" in text and "REVIEW" in text and "why b" in text and "**a**" not in text


def test_nothing_to_do_renders_nothing():
    assert attention.render([]) == "" and attention.collect(S([])) == []


def test_unresolvable_upstreams_are_listed():
    assert "upstream cannot be resolved" in attention.render([], [("pkg-x", "no tags")])


def test_the_actual_findings_are_shown_not_just_the_state():
    r = rec("pkg-x", "trixie", "REVIEW", "2026-01-01", "preflight REVIEW")
    r["evidence"] = {"preflight": [{"rule": "PKG-003", "status": "REVIEW", "summary": "pkg-config could not evaluate the module"}, {"rule": "BLD-001", "status": "PASS", "summary": "ok"}]}
    text = attention.render([r])
    assert "PKG-003: pkg-config could not evaluate the module" in text and "BLD-001" not in text


def test_a_stuck_record_the_latest_run_no_longer_refers_to_is_not_reported():
    old = rec("pkg-moved-on", "trixie", "BLOCKED_DEPENDENCY", "2026-01-01")
    old["candidate_id"] = "sha256:" + "1" * 64
    live = rec("pkg-live", "trixie", "REVIEW", "2026-01-01")
    live["candidate_id"] = "sha256:" + "2" * 64
    got = attention.collect(S([old, live]), {"sha256:" + "2" * 64})
    assert [r["repo"] for r in got] == ["pkg-live"]
    assert len(attention.collect(S([old, live]))) == 2                  # without a run report nothing is hidden
