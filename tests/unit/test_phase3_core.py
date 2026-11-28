"""Targets policy, versioning, state machine, dependency graph, build classification and fallback strategy (offline)."""
import shutil
from pathlib import Path

import pytest

from menta_ci import build, graph, states
from menta_ci.build import BuildAttempt, build_chain, classify, resolve_chain, unmet_from_log
from menta_ci.targets import DEFAULT_POLICY, load_targets
from menta_ci.version import candidate_version
from menta_ci.debian import compare_versions

LOGS = Path(__file__).parents[1] / "fixtures" / "sbuild-logs"


# ---------------- target policy: Stable never sees Sid ----------------
def test_policy_targets_and_fallback_chain():
    t = load_targets()
    assert resolve_chain(t, "trixie")[0].name == "trixie-native" and [x.name for x in resolve_chain(t, "trixie")] == ["trixie-native", "trixie-backports"]
    assert [x.name for x in resolve_chain(t, "sid")] == ["sid"]
    assert t["sid"].channel == "unstable" and t["trixie-native"].channel == "staging"
    with pytest.raises(ValueError):
        resolve_chain(t, "bookworm")


@pytest.mark.parametrize("bad_suite", ["unstable", "sid", "testing", "forky", "experimental"])
def test_a_stable_target_that_permits_a_sid_like_suite_is_rejected_at_load(tmp_path, bad_suite):
    shutil.copytree(DEFAULT_POLICY, tmp_path / "p")
    f = tmp_path / "p" / "targets.toml"
    f.write_text(f.read_text().replace('archive_suites = ["trixie", "trixie-updates"]', f'archive_suites = ["trixie", "{bad_suite}"]', 1))
    with pytest.raises(ValueError, match="Sid-like"):
        load_targets(tmp_path / "p")


def test_sid_like_suites_are_forbidden_for_stable_but_not_for_sid():
    t = load_targets()
    assert "unstable" in t["trixie-native"].forbidden_suites and not t["sid"].forbidden_suites
    assert not set(t["trixie-backports"].permitted_suites) & set(t["trixie-native"].forbidden_suites)


# ---------------- versioning matrix (dpkg is the only judge) ----------------
SUF = ("~deb13", "~deb13+bpo", "")


@pytest.mark.parametrize("cl,up,suffix,accepted,expect", [
    ("1.29.1-1menta2", "1.29.3", "", (), "1.29.3-1menta1"),                       # new upstream restarts the menta counter
    ("1.29.1-1menta2", "1.29.3", "~deb13", (), "1.29.3-1menta1~deb13"),
    ("1.29.1-1menta2", "1.29.1", "", (), "1.29.1-1menta2"),                       # same upstream: maintainer's revision stands
    ("1.29.1-1menta2~deb13", "1.29.1", "~deb13", (), "1.29.1-1menta2~deb13"),     # existing stable suffix is not doubled
    ("1.29.1-1menta2", "1.29.1", "", ("1.29.1-1menta2",), "1.29.1-1menta3"),     # never equal to an accepted build
    ("1.29.1-1menta2", "1.29.1", "~deb13", ("1.29.1-1menta4~deb13",), "1.29.1-1menta5~deb13"),
    ("1:2.0-1menta1", "2.1", "", (), "1:2.1-1menta1"),                            # epoch preserved
    ("1.0-1", "1.1", "", (), "1.1-1menta1"),                                      # plain Debian revision gains the menta family
])
def test_candidate_version_matrix(cl, up, suffix, accepted, expect):
    assert candidate_version(cl, up, suffix, accepted, SUF) == expect


def test_version_ordering_properties_against_dpkg():
    sid, native, bpo = "1.29.3-1menta1", "1.29.3-1menta1~deb13", "1.29.3-1menta1~deb13+bpo"
    assert compare_versions(native, "lt", bpo) and compare_versions(bpo, "lt", sid)         # ~ sorts before: sid build outranks stable builds
    assert compare_versions("1.29.3-1menta2~deb13", "gt", native)                           # N increments dominate the suffix
    assert compare_versions("1.29.3-1menta1~deb13", "gt", "1.29.1-1menta9")                 # new upstream always wins
    assert compare_versions("1:1.0-1menta1", "gt", "9.9-1menta99")                          # epoch
    # Menta vs future Debian: the Menta suffix does NOT always outrank Debian (plan 6.3) ...
    assert compare_versions("1.29.3-2", "gt", "1.29.3-1menta99") and compare_versions("1.30.0-1", "gt", "1.29.3-1menta99")
    # ... but, deliberately or not, it does outrank Debian's *same revision*: documented consequence of the versioning scheme
    assert compare_versions("1.29.3-1menta1", "gt", "1.29.3-1")


# ---------------- state machine ----------------
def test_states_forward_only_and_hold_reentry():
    assert states.transition("DISCOVERED", "VALIDATING") == "VALIDATING"
    for a, b in [("DISCOVERED", "AUTHORIZED"), ("VALIDATING", "DISPATCHED"), ("AUTHORIZED", "BUILT"), ("BUILT", "PUBLISHED")]:
        assert not states.can_transition(a, b)                 # gates cannot be skipped
    assert states.can_transition("DISPATCHED", "BLOCKED_DEPENDENCY") and states.can_transition("VALIDATING", "REVIEW")
    assert states.can_transition("FAIL", "VALIDATING")          # new packaging commit => validated again
    assert not states.can_transition("FAIL", "AUTHORIZED") and not states.can_transition("PUBLISHED", "VALIDATING")
    with pytest.raises(ValueError):
        states.transition("BUILT", "DISCOVERED")


# ---------------- dependency graph ----------------
def node(name, bds, binaries=None, provides=()):
    from debian.deb822 import Deb822
    n = graph.SourceNode(name, f"pkg-{name}", "1.0", stanza=Deb822({"Source": name}))
    n.build_depends = {"Build-Depends": bds}
    for b in (binaries or [name]):
        n.binaries[b] = {"arch": "any", "provides": set(provides), "depends": "", "stanza": Deb822({"Package": b})}
    return n


def test_waves_follow_build_dependencies():
    nodes = [node("a", "debhelper-compat (= 13)"), node("b", "liba-dev (>= 1)", ["b"]), node("c", "libb-dev | libx-dev, libz-dev"),
             node("d", "debhelper"), ]
    nodes[0].binaries = {"liba-dev": nodes[0].binaries["a"]}
    nodes[1].binaries = {"libb-dev": nodes[1].binaries["b"]}
    g = graph.build_graph(nodes, "amd64")
    waves, cycles = g.schedule()
    assert cycles == [] and waves[0] == ["a", "d"] and waves[1] == ["b"] and waves[2] == ["c"]
    assert g.external["c"] == {"libz-dev"}                   # first alternative only (sbuild's apt resolver); externals reported, not guessed


def test_cycles_are_reported_and_hold_only_the_cycle_members():
    a, b, c = node("a", "libb"), node("b", "liba"), node("c", "debhelper")
    a.binaries = {"liba": a.binaries["a"]}
    b.binaries = {"libb": b.binaries["b"]}
    waves, cycles = graph.build_graph([a, b, c], "amd64").schedule()
    assert cycles and set(cycles[0]) >= {"a", "b"}
    assert ["c"] in waves                                     # unrelated source still scheduled


def test_arch_and_profile_restrictions_are_evaluated_not_ignored():
    n = node("x", "libfoo [linux-any], libbar [!amd64], libbaz <!nocheck>, libqux <pkg.x.stage1>, libhurd [hurd-any]")
    names = {a[0]["name"] for a in graph.build_requirements(n, "amd64")}
    assert names == {"libfoo", "libbaz"}
    assert "libqux" in {a[0]["name"] for a in graph.build_requirements(n, "amd64", frozenset({"pkg.x.stage1"}))}


def test_virtual_provides_create_edges_and_ambiguity_is_reported():
    p1, p2 = node("p1", "debhelper"), node("p2", "debhelper")
    p1.binaries["p1"]["provides"] = {"virt"}
    p2.binaries["p2"]["provides"] = {"virt"}
    u = node("u", "virt")
    g = graph.build_graph([p1, p2, u], "amd64")
    assert g.ambiguous == {"u": {"virt": ["p1", "p2"]}} and not g.edges["u"]
    g2 = graph.build_graph([p1, u], "amd64")
    assert g2.edges["u"] == {"p1"}


# ---------------- build outcome classification from real sbuild logs ----------------
def test_classification_from_real_sbuild_logs():
    ok, dep, cc = [(LOGS / f"{n}.build").read_text() for n in ("ok", "dep", "cc")]
    assert classify(ok, 0, "", "successful") == "built"
    assert classify(dep, 3, "install-deps", "given-back") == "dependency"
    assert classify(cc, 2, "build", "attempted") == "build"
    assert classify("", 1, "", "") == "infra" and classify("", 1, "apt-get-update", "failed") == "infra"
    assert classify("", 0, "", "") == "infra"                                   # exit 0 without a 'successful' summary is not a success
    assert any("no-such-package-xyz" in u and "not installable" in u for u in unmet_from_log(dep))


# ---------------- strategy: backports ONLY for dependency failures ----------------
def fake_runner(script):
    calls = []

    def run(dsc, target, outdir, arch, extra, export):
        calls.append((target.name, extra))
        kind, unmet = script[target.name]
        a = BuildAttempt(target.name, target.suite, kind, 0 if kind == "built" else 1, "", "", outdir, None, unmet=unmet,
                         changes=Path("x.changes") if kind == "built" else None)
        return a
    return run, calls


def chain():
    return resolve_chain(load_targets(), "trixie")


def test_native_success_never_tries_backports(tmp_path):
    run, calls = fake_runner({"trixie-native": ("built", [])})
    out = build_chain(Path("x.dsc"), chain(), tmp_path, runner=run)
    assert out.state == "BUILT" and not out.used_backports and [c[0] for c in calls] == ["trixie-native"]


def test_dependency_failure_falls_back_to_backports_in_isolation(tmp_path):
    run, calls = fake_runner({"trixie-native": ("dependency", ["debhelper-compat (= 14) not installable"]), "trixie-backports": ("built", [])})
    out = build_chain(Path("x.dsc"), chain(), tmp_path, runner=run)
    assert out.state == "BUILT" and out.used_backports
    assert calls[0][1] == () and calls[1][1] == ("deb http://deb.debian.org/debian trixie-backports main",)   # backports only in 2nd attempt


@pytest.mark.parametrize("kind,state", [("build", "FAIL"), ("infra", "INFRA_ERROR")])
def test_generic_failures_never_trigger_backports(tmp_path, kind, state):
    run, calls = fake_runner({"trixie-native": (kind, []), "trixie-backports": ("built", [])})
    out = build_chain(Path("x.dsc"), chain(), tmp_path, runner=run)
    assert out.state == state and [c[0] for c in calls] == ["trixie-native"] and "no backports fallback" in out.reason


def test_unresolvable_everywhere_is_blocked_dependency_with_evidence(tmp_path):
    run, calls = fake_runner({"trixie-native": ("dependency", ["foo not installable"]), "trixie-backports": ("dependency", ["foo (>= 9) not installable"])})
    out = build_chain(Path("x.dsc"), chain(), tmp_path, runner=run)
    assert out.state == "BLOCKED_DEPENDENCY" and "foo (>= 9)" in out.reason and len(calls) == 2


def test_backports_failure_after_fallback_is_a_build_failure_not_blocked(tmp_path):
    run, _ = fake_runner({"trixie-native": ("dependency", ["x"]), "trixie-backports": ("build", [])})
    assert build_chain(Path("x.dsc"), chain(), tmp_path, runner=run).state == "FAIL"


def test_sid_has_no_fallback_chain(tmp_path):
    run, calls = fake_runner({"sid": ("dependency", ["y"])})
    out = build_chain(Path("x.dsc"), resolve_chain(load_targets(), "sid"), tmp_path, runner=run)
    assert out.state == "BLOCKED_DEPENDENCY" and [c[0] for c in calls] == ["sid"]


def test_sbuild_environment_carries_no_secrets(monkeypatch):
    for k in ("GITHUB_TOKEN", "GH_TOKEN", "ANTHROPIC_API_KEY", "SIGNING_KEY", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(k, "secret")
    env = build.clean_env()
    assert not set(env) - {"PATH", "HOME", "LANG", "USER", "LOGNAME", "TMPDIR"}


def test_unmet_extraction_handles_virtual_packages_without_a_but_clause():
    """Regression from a real run: apt prints 'Depends: debhelper-compat (= 14)' with no 'but ...' for a virtual package."""
    u = unmet_from_log((LOGS / "dep-virtual.build").read_text())
    assert any(x.startswith("Depends: debhelper-compat (= 14)") for x in u)
    assert any("unsatisfiable: debhelper-compat" in x and "(= 14)" in x for x in u)
    assert classify("", 3, "install-deps", "given-back") == "dependency"
