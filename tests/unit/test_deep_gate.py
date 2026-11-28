"""deep_gate orchestration with the heavy runners stubbed: no pass by omission, ordering, and the cheap-gates-first rule."""
from pathlib import Path

import pytest

from menta_ci import deep_gate, final_gate
from menta_ci.results import Result


def stub(monkeypatch, calls):
    ok = lambda rule: [Result(rule, "PASS", "trixie-native", "ok")]
    monkeypatch.setattr(deep_gate.chroot_env, "base_tarball", lambda suite: Path("/nonexistent/base.tar.gz"))
    monkeypatch.setattr(deep_gate.piuparts_runner, "run", lambda *a, **k: calls.append("piuparts") or ok("PRT-001"))
    monkeypatch.setattr(deep_gate.upgrade, "purge_reinstall_test", lambda *a, **k: calls.append("purge") or ok("UPG-006"))
    monkeypatch.setattr(deep_gate.upgrade, "upgrade_test", lambda *a, **k: calls.append("upgrade") or type("O", (), {"results": ok("UPG-002")})())
    monkeypatch.setattr(deep_gate.upgrade, "settings_survival_test", lambda *a, **k: calls.append("settings") or ok("MIG-002"))
    monkeypatch.setattr(deep_gate.autopkgtest_runner, "run", lambda *a, **k: calls.append("autopkgtest") or ok("TST-001"))
    monkeypatch.setattr(deep_gate.repo_validation, "validate_set", lambda *a, **k: calls.append("repo") or ok("REPO-001"))


BODY = {"build_environment": "trixie-native", "candidate": {"architecture": "amd64", "source_package": "zz"}}


@pytest.fixture
def bundle(tmp_path):
    for n in ("zz_1_amd64.deb", "zz-dbgsym_1_amd64.deb", "zz_1.dsc"):
        (tmp_path / n).write_text("x")
    return tmp_path


def test_with_a_published_baseline_everything_runs(monkeypatch, bundle, tmp_path):
    calls = []
    stub(monkeypatch, calls)
    cfg = deep_gate.DeepConfig(tmp_path / "w", baseline_debs=lambda s, t: [Path("old.deb")], snapshot_provider=lambda t: None)
    rs = deep_gate.deep_results(bundle, BODY, cfg)
    assert calls == ["piuparts", "purge", "upgrade", "settings", "autopkgtest", "repo"] and all(r.status == "PASS" for r in rs)


def test_without_a_baseline_the_upgrade_is_not_applicable_with_a_reason_never_a_pass(monkeypatch, bundle, tmp_path):
    calls = []
    stub(monkeypatch, calls)
    rs = deep_gate.deep_results(bundle, BODY, deep_gate.DeepConfig(tmp_path / "w", snapshot_provider=lambda t: None))
    na = [r for r in rs if r.status == "NOT_APPLICABLE"]
    assert {r.rule_id for r in na} == {"UPG-002", "MIG-002"} and "no published baseline" in na[0].summary and "upgrade" not in calls
    assert not any(r.rule_id in ("UPG-002", "MIG-002") and r.status == "PASS" for r in rs)


def test_dbgsym_packages_are_not_part_of_the_installation_tests(monkeypatch, bundle, tmp_path):
    seen = []
    stub(monkeypatch, [])
    monkeypatch.setattr(deep_gate.piuparts_runner, "run", lambda debs, *a, **k: seen.extend(d.name for d in debs) or [])
    deep_gate.deep_results(bundle, BODY, deep_gate.DeepConfig(tmp_path / "w", snapshot_provider=lambda t: None))
    assert seen == ["zz_1_amd64.deb"]


def test_a_missing_dsc_fails_autopkgtest_instead_of_silently_skipping_it(monkeypatch, bundle, tmp_path):
    stub(monkeypatch, [])
    (bundle / "zz_1.dsc").unlink()
    rs = deep_gate.deep_results(bundle, BODY, deep_gate.DeepConfig(tmp_path / "w", snapshot_provider=lambda t: None))
    assert any(r.rule_id == "TST-001" and r.status == "FAIL" for r in rs)
