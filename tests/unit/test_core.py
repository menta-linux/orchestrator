import json
import pytest
import jsonschema
from menta_ci import candidate, debian, discovery
from menta_ci.results import Result, verdict, validate_results, exit_code


def _fields(**kw):
    f = dict(schema_version=1, source_package="s", upstream_version="1.0", source_sha256="a" * 64,
             packaging_commit="c1", target="trixie", architecture="amd64", environment_digest="e", policy_digest="b" * 64)
    f.update(kw)
    return f


def test_candidate_id_deterministic_and_input_sensitive():
    assert candidate.candidate_id(_fields()) == candidate.candidate_id(dict(reversed(list(_fields().items()))))
    base = candidate.candidate_id(_fields())
    for k, v in [("packaging_commit", "c2"), ("target", "sid"), ("source_sha256", "d" * 64), ("policy_digest", "e" * 64)]:
        assert candidate.candidate_id(_fields(**{k: v})) != base  # packaging change => re-validation identity


def test_candidate_rejects_bad_input():
    with pytest.raises(jsonschema.ValidationError):
        candidate.candidate_id(_fields(source_sha256="nothex"))


def test_policy_digest_changes_with_policy(tmp_path):
    (tmp_path / "r.toml").write_text("a")
    d1 = candidate.policy_digest(tmp_path)
    (tmp_path / "r.toml").write_text("b")
    assert candidate.policy_digest(tmp_path) != d1


def test_result_schema_requires_evidence_for_fail():
    with pytest.raises(jsonschema.ValidationError):
        validate_results([Result("PKG-001", "FAIL", "trixie", "x", {})])
    validate_results([Result("PKG-001", "FAIL", "trixie", "x", {"a": 1}, expected="e", actual="a", reproduction="r")])


def test_na_must_be_justified():
    with pytest.raises(jsonschema.ValidationError):
        validate_results([Result("PKG-004", "NOT_APPLICABLE", "trixie", "no")])


def test_empty_result_list_is_not_a_pass():
    assert verdict([]) == "REVIEW"
    assert exit_code("REVIEW") == 2


def test_verdict_worst_wins():
    ok = Result("PKG-001", "PASS", "t", "ok")
    rv = Result("PKG-008", "REVIEW", "t", "r", {"a": 1}, expected="e", actual="a", reproduction="x")
    fl = Result("PKG-004", "FAIL", "t", "f", {"a": 1}, expected="e", actual="a", reproduction="x")
    assert verdict([ok]) == "PASS" and verdict([ok, rv]) == "REVIEW" and verdict([ok, rv, fl]) == "FAIL"


@pytest.mark.parametrize("a,op,b", [
    ("1.29.3-1menta1~deb13u1", "gt", "1.29.2-1menta5~deb13u1"),
    ("1.29.3-1menta1~deb13u1", "lt", "1.29.3-1menta1"),          # tilde sorts before: trixie < sid build
    ("1:1.0-1", "gt", "9.9-1"),                                    # epoch
    ("1.29.3-1", "lt", "1.29.3-1menta1"),
])
def test_dpkg_version_order(a, op, b):
    assert debian.compare_versions(a, op, b)


def _repo(name, **files):
    return discovery.Repo(name, files=files)


GOOD_CTL = "Source: foo\nSection: x\n\nPackage: foo\nArchitecture: any\nDescription: d\n d\n"
import sys as _sys
from pathlib import Path
_sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth as _synth
WF = _synth.conforming_workflow()


def test_new_valid_repo_enrolled_without_code_change():
    e = discovery.check(_repo("pkg-brand-new", **{"debian/control": GOOD_CTL, "debian/watch": "version=4\n",
                                                   ".github/workflows/build.yml": WF}))
    assert e.enrolled and e.source_package == "foo"


@pytest.mark.parametrize("files,why", [
    ({}, "no debian/control"),
    ({"debian/control": "garbage without source\n", "debian/watch": "v", ".github/workflows/build.yml": WF}, "malformed"),
    ({"debian/control": GOOD_CTL, ".github/workflows/build.yml": WF}, "no debian/watch"),
    ({"debian/control": GOOD_CTL, "debian/watch": "v"}, "no standard build workflow"),
    ({"debian/control": GOOD_CTL, "debian/watch": "v", ".github/workflows/build.yml": "on: push\n"}, "workflow_dispatch"),
])
def test_invalid_repo_reported_not_enrolled(files, why):
    e = discovery.check(_repo("pkg-bad", **files))
    assert not e.enrolled and any(why in r for r in e.reasons)
