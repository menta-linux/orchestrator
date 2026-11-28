"""DEP-001..005 with a synthetic archive (real dose solver runs): backports must be minimal, unambiguous, non-core, attributed."""
import subprocess
import sys
from pathlib import Path

import pytest
from debian.deb822 import Deb822

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
from menta_ci import archive, dose  # noqa: E402
from menta_ci.graph import SourceNode  # noqa: E402
from menta_ci.menta_toml import PackageConfig  # noqa: E402
from menta_ci.targets import load_targets  # noqa: E402
from menta_ci.validators import dependency_rules as dr  # noqa: E402

T = load_targets()["trixie-backports"]
POLICY = dr.load_policy()


def pk(name, ver, depends="", prio="optional", arch="amd64", extra=""):
    return f"Package: {name}\nVersion: {ver}\nArchitecture: {arch}\nPriority: {prio}\n" + (f"Depends: {depends}\n" if depends else "") + extra + "\n"


class World:
    def __init__(self, tmp, stable, backports):
        self.tmp, self.stable, self.bpo = tmp, [pk("build-essential", "1"), *stable], backports   # dose adds an implicit build-essential dependency
        self.n = 0

    def index(self, allowed):
        self.n += 1
        d = self.tmp / f"idx{self.n}"
        d.mkdir()
        (d / "stable").write_text("".join(self.stable))
        names = lambda s: s.split("\n", 1)[0][9:]
        (d / "bpo").write_text("".join(p for p in self.bpo if allowed is None or names(p) in allowed))
        return [d / "stable", d / "bpo"]


def source(build_depends):
    from debian.deb822 import Deb822 as D
    n = SourceNode("app", "pkg-app", "1.0", stanza=D({"Source": "app", "Architecture": "any"}))
    n.build_depends = {"Build-Depends": build_depends}
    n.binaries = {"app": {"arch": "any", "provides": set(), "depends": "", "stanza": D({"Package": "app", "Architecture": "any"})}}
    return n


def dep003(tmp, world, bd, installed, cfg=PackageConfig(), policy=POLICY, upgraded=(), new=()):
    node = source(bd)
    solv = dr.make_solvable([node], [], world.index, "app", "amd64")
    return dr.dep003_minimal(installed, solv, cfg.approved_backports, list(upgraded), list(new), policy, cfg, T, "repro")


def base_world(tmp, extra_bpo=()):
    return World(tmp, [pk("libfoo-dev", "1", "libfoo1"), pk("libfoo1", "1"), pk("libbar", "1")],
                 [pk("libfoo-dev", "2.1~bpo13+1", "libfoo2 (= 2.1~bpo13+1)"), pk("libfoo2", "2.1~bpo13+1"), *extra_bpo])


# ---------------- DEP-003 ----------------
def test_minimal_unique_set_passes(tmp_path):
    r = dep003(tmp_path, base_world(tmp_path), "libfoo-dev (>= 2)", ["libfoo-dev", "libfoo2"])
    assert r.status == "PASS" and r.evidence["minimal_forward"] == ["libfoo-dev", "libfoo2"]


def test_unneeded_backports_package_requires_review(tmp_path):
    w = base_world(tmp_path, [pk("libextra", "9~bpo13+1")])
    r = dep003(tmp_path, w, "libfoo-dev (>= 2)", ["libfoo-dev", "libfoo2", "libextra"])
    assert r.status == "REVIEW" and r.evidence["unnecessary"] == ["libextra"] and "not necessary" in r.actual


def test_maintainer_approval_clears_the_unneeded_package(tmp_path):
    w = base_world(tmp_path, [pk("libextra", "9~bpo13+1")])
    cfg = PackageConfig(approved_backports=frozenset({"libextra"}))
    assert dep003(tmp_path, w, "libfoo-dev (>= 2)", ["libfoo-dev", "libfoo2", "libextra"], cfg).status == "PASS"


def test_ambiguous_resolution_requires_review(tmp_path):
    w = World(tmp_path, [pk("base", "1")], [pk("x-dev", "2.1~bpo13+1"), pk("y-dev", "2.1~bpo13+1")])
    r = dep003(tmp_path, w, "x-dev | y-dev", ["x-dev", "y-dev"])
    assert r.status == "REVIEW" and "ambiguous" in r.summary and r.evidence["minimal_forward"] != r.evidence["minimal_reverse"]


def test_installed_set_that_does_not_solve_the_build_is_review_not_pass(tmp_path):
    r = dep003(tmp_path, base_world(tmp_path), "libfoo-dev (>= 2)", ["libfoo-dev"])      # libfoo2 missing
    assert r.status == "REVIEW" and "cannot model" in r.summary


def test_no_backports_means_not_applicable_with_reason(tmp_path):
    assert dep003(tmp_path, base_world(tmp_path), "libfoo1", []).status == "NOT_APPLICABLE"


def test_invasiveness_limits_are_review_and_package_local_limit_overrides(tmp_path):
    w = base_world(tmp_path)
    pol = {**POLICY, "max_upgraded_packages": 1}
    r = dep003(tmp_path, w, "libfoo-dev (>= 2)", ["libfoo-dev", "libfoo2"], policy=pol, upgraded=["libfoo-dev", "libfoo2"])
    assert r.status == "REVIEW" and "upgraded from backports" in r.actual
    ok = dep003(tmp_path, w, "libfoo-dev (>= 2)", ["libfoo-dev", "libfoo2"], PackageConfig(max_backports=5), pol, upgraded=["libfoo-dev", "libfoo2"])
    assert ok.status == "PASS"


# ---------------- DEP-002 / DEP-005 / DEP-001 ----------------
def snap(suite_meta):
    s = {}
    for suite, meta in suite_meta.items():
        ss = archive.SuiteSnapshot(suite, "x", "", "", {})
        for name, (prio, ess) in meta.items():
            ss.meta[name] = (prio, ess, name)
            ss.index[(name, "amd64")] = {"1"}
        s[suite] = ss
    return archive.ArchiveSnapshot("t", s)


def test_core_stable_components_are_protected_even_when_a_resolver_offers_them():
    stable = snap({"trixie": {"libc6": ("required", False), "coreutils": ("required", True), "libfoo": ("optional", False),
                              "sysvinit-utils": ("important", False)}})
    for core in ("libc6", "coreutils", "sysvinit-utils"):
        r = dr.dep002_core([(core, "9~bpo13+1")], stable, T, POLICY, "r")
        assert r.status == "FAIL" and r.evidence["replaced"][0]["package"] == core
    assert dr.dep002_core([("libfoo", "2.1~bpo13+1"), ("brand-new", "1~bpo13+1")], stable, T, POLICY, "r").status == "PASS"


def test_package_local_forbid_and_approve():
    cfg = PackageConfig(forbid_backports=frozenset({"libgtk-3-0t64"}), approved_backports=frozenset({"debhelper"}))
    r = dr.dep005_local(["debhelper", "libgtk-3-0t64"], cfg, T, "r")
    assert [x.status for x in r] == ["FAIL", "INFO"] and r[0].evidence["forbidden"] == ["libgtk-3-0t64"]
    assert dr.dep005_local(["x"], PackageConfig(), T, "r")[0].status == "NOT_APPLICABLE"
    assert dr.dep005_local(["x"], PackageConfig(forbid_backports=frozenset({"y"})), T, "r")[0].status == "PASS"


def test_provenance_is_complete_with_direct_and_transitive_roles(tmp_path):
    s = snap({"trixie": {"a-dev": ("optional", False), "a-lib": ("optional", False)}, "trixie-backports": {"deb": ("optional", False)}})
    s.suites["trixie-backports"].provides["debhelper-compat"] = [("deb", "1", "14")]
    bi = tmp_path / "x.buildinfo"
    bi.write_text("Source: x\nInstalled-Build-Depends:\n a-dev (= 1),\n a-lib (= 1),\n deb (= 1)\n")
    node = source("a-dev, debhelper-compat (= 14)")
    prov = {p["package"]: p for p in dr.provenance(bi, T, s, node, "amd64")}
    assert (prov["a-dev"]["role"], prov["a-lib"]["role"], prov["deb"]["role"]) == ("direct", "transitive", "direct")   # deb provides the virtual dep
    assert prov["deb"]["suite"] == "trixie-backports"
    assert dr.dep001(list(prov.values()), T, "r").status == "PASS"
    bi.write_text("Source: x\nInstalled-Build-Depends:\n ghost (= 7)\n")
    assert dr.dep001(dr.provenance(bi, T, s, node, "amd64"), T, "r").status == "FAIL"


# ---------------- DEP-004 runtime installability ----------------
def make_deb(tmp, name, depends):
    d = tmp / f"deb-{name}" / "DEBIAN"
    d.mkdir(parents=True)
    (d / "control").write_text(f"Package: {name}\nVersion: 1.0\nArchitecture: amd64\nMaintainer: T <t@e.org>\nDescription: t\n" +
                               (f"Depends: {depends}\n" if depends else ""))
    out = tmp / f"{name}.deb"
    subprocess.run(["dpkg-deb", "--build", str(tmp / f"deb-{name}"), str(out)], check=True, capture_output=True)
    return out


def test_runtime_installable_from_stable_only(tmp_path):
    w = base_world(tmp_path)
    r = dr.dep004_runtime([make_deb(tmp_path, "app", "libfoo1")], w.index, "", [], T, "amd64", "r")
    assert r.status == "PASS" and r.evidence["runtime_backports"] == []


def test_runtime_needs_backports_is_recorded_minimally(tmp_path):
    w = base_world(tmp_path, [pk("libextra", "9~bpo13+1")])
    r = dr.dep004_runtime([make_deb(tmp_path, "app", "libfoo-dev (>= 2)")], w.index, "", ["libfoo-dev", "libfoo2", "libextra"], T, "amd64", "r")
    assert r.status == "INFO" and r.evidence["runtime_backports"] == ["libfoo-dev", "libfoo2"] and "backports suite" in r.summary


def test_runtime_uninstallable_anywhere_fails_with_evidence(tmp_path):
    w = base_world(tmp_path)
    r = dr.dep004_runtime([make_deb(tmp_path, "app", "libnonexistent (>= 1)")], w.index, "", [], T, "amd64", "r")
    assert r.status == "FAIL" and "libnonexistent" in r.actual


def test_runtime_needing_more_backports_than_the_build_used_is_review(tmp_path):
    w = base_world(tmp_path)
    r = dr.dep004_runtime([make_deb(tmp_path, "app", "libfoo-dev (>= 2)")], w.index, "", [], T, "amd64", "r")   # build used none
    assert r.status == "REVIEW" and "beyond the build-time set" in r.summary
