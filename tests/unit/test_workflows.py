"""The GitHub Actions workflows enforce the plan's security model; checked structurally from the parsed YAML."""
import re
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import synth  # noqa: E402
from menta_ci import workflow_conformance as wc  # noqa: E402
from menta_ci.reconcile import artifact_name, run_name  # noqa: E402

ROOT = Path(__file__).parents[2]
WORKFLOWS = {p.name: p for p in sorted((ROOT / ".github/workflows").glob("*.yml"))}
SHA = re.compile(r"@[0-9a-f]{40}$")


def load(name):
    return yaml.safe_load(WORKFLOWS[name].read_text())


def on(doc):
    return doc.get(True, doc.get("on"))


def steps(doc):
    return [s for j in doc["jobs"].values() for s in j.get("steps", [])]


def test_all_expected_workflows_exist_and_parse():
    assert set(WORKFLOWS) == {"validate.yml", "weekly.yml", "reconcile.yml", "build-worker.yml", "status.yml"}


def test_every_third_party_action_is_pinned_to_a_full_commit_sha():
    for name in WORKFLOWS:
        for s in steps(load(name)):
            if "uses" in s:
                assert SHA.search(s["uses"]), (name, s["uses"])


@pytest.mark.parametrize("name", ["validate.yml", "weekly.yml", "reconcile.yml", "build-worker.yml"])
def test_least_privilege_defaults(name):
    doc = load(name)
    assert doc["permissions"] == {"contents": "read"}
    text = WORKFLOWS[name].read_text()
    assert "pull_request_target" not in text and "write-all" not in text and "id-token" not in text


def test_status_page_workflow_is_read_only_apart_from_deploying_pages():
    doc, text = load("status.yml"), WORKFLOWS["status.yml"].read_text()
    assert doc["permissions"] == {"contents": "read", "pages": "write", "id-token": "write"}
    assert "secrets." not in text and "MENTA_CI_APP" not in text and "--dispatch" not in text and "pull_request" not in text
    assert doc["jobs"]["status"]["environment"]["name"] == "github-pages"


def test_pull_request_validation_has_no_secrets_environment_or_dispatch():
    text = WORKFLOWS["validate.yml"].read_text()
    assert "secrets." not in text and "environment:" not in text and "MENTA_CI_APP" not in text and "--dispatch" not in text and "GH_TOKEN" not in text
    assert "pull_request" in on(load("validate.yml"))


def test_weekly_schedule_manual_rerun_and_serialization():
    doc = load("weekly.yml")
    assert on(doc)["schedule"] == [{"cron": "17 9 * * *"}]          # daily on purpose: idempotent, and GitHub schedules are best effort
    inputs = on(doc)["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"only", "include_current", "dispatch", "targets"} and inputs["dispatch"]["default"] is False
    # weekly and reconcile read and rewrite the same state: one queue, never in parallel, never cancelling a run in progress
    assert doc["concurrency"] == {"group": "orchestrator-state", "cancel-in-progress": False} == load("reconcile.yml")["concurrency"]


def test_weekly_is_a_dry_run_unless_the_production_variable_and_the_input_both_say_otherwise():
    script = next(s["run"] for s in steps(load("weekly.yml")) if s.get("name") == "Weekly run")
    assert '"$DISPATCH" = "true" ] && [ "$PRODUCTION" = "true"' in script
    # --dispatch (the only flag that can cause a remote WRITE) appears once, inside the guarded branch; plain --allow-remote is read-only discovery
    assert script.count("--dispatch") == 1
    guarded = script[script.index('"$DISPATCH" = "true"'):script.index("else")]
    assert "--dispatch" in guarded and "--dispatch" not in script[script.index("else"):]


def test_secrets_exist_only_in_the_protected_orchestrator_environment():
    for name in ("weekly.yml", "reconcile.yml"):
        for j in load(name)["jobs"].values():
            assert j["environment"] == "orchestrator"
    assert "secrets." not in WORKFLOWS["build-worker.yml"].read_text()          # the worker holds only the public key
    assert "SIGNING_KEY" not in WORKFLOWS["reconcile.yml"].read_text()          # reconciliation verifies; it never signs


def test_github_app_token_is_narrow():
    for name, want in (("weekly.yml", "write"), ("reconcile.yml", "read")):
        app = next(s for s in steps(load(name)) if s.get("id") == "app")
        assert app["with"]["permission-actions"] == want and app["with"]["permission-contents"] == "read" and app["with"]["owner"] == "menta-linux"
        assert not any(k.startswith("permission-") and k not in ("permission-actions", "permission-contents", "permission-metadata") for k in app["with"])


def test_no_untrusted_expression_is_interpolated_into_a_shell_script():
    """Inputs and secrets reach scripts only through env vars (plan 10: never interpolate untrusted values into shell)."""
    bad = re.compile(r"\$\{\{\s*(inputs|github\.event|secrets|vars)\.")
    for name in WORKFLOWS:
        for s in steps(load(name)):
            if "run" in s:
                assert not bad.search(s["run"]), (name, s.get("name"), s["run"][:120])


def test_worker_validates_identifiers_before_any_use_and_binds_the_checkout_to_the_authorized_commit():
    doc = load("build-worker.yml")
    assert set(on(doc)["workflow_call"]["inputs"]) == {"candidate_id", "authorization_id", "orchestrator_sha"}
    st = steps(doc)
    assert "sha256:[0-9a-f]{64}" in st[0]["run"] and "[0-9a-f]{64}" in st[0]["run"]
    checkout = next(s for s in st if s.get("name", "").startswith("Check out the authorized"))
    assert checkout["with"]["ref"] == "${{ steps.auth.outputs.commit }}" and checkout["with"]["persist-credentials"] is False
    assert any("menta_ci.worker" in s.get("run", "") for s in st) and "--public-key" in next(s["run"] for s in st if s.get("id") == "worker")


def test_worker_always_uploads_the_bundle_and_then_fails_unless_built():
    st = steps(load("build-worker.yml"))
    up = next(s for s in st if str(s.get("uses", "")).startswith("actions/upload-artifact"))
    assert up["if"] == "always()" and up["with"]["if-no-files-found"] == "error" and up["with"]["retention-days"] == 30
    assert "steps.worker.outputs.rc" in st[-1]["run"] and st[-1]["if"] == "always()"


def test_correlation_names_match_the_reconciler_exactly():
    cid = "sha256:" + "0123456789abcdef" * 4
    assert wc.RUN_NAME.replace("${{ inputs.candidate_id }}", cid) == run_name(cid)
    st = steps(load("build-worker.yml"))
    short = next(s for s in st if s.get("id") == "short")
    import os, subprocess
    out = subprocess.run(["bash", "-c", short["run"]], capture_output=True, text=True, env={**os.environ, "CANDIDATE_ID": cid, "GITHUB_OUTPUT": "/dev/stdout"}).stdout.strip()
    up = next(s for s in st if str(s.get("uses", "")).startswith("actions/upload-artifact"))
    assert up["with"]["name"].replace("${{ steps.short.outputs.id }}", out.removeprefix("id=")) == artifact_name(cid)
    assert yaml.safe_load((ROOT / "templates/pkg-build.yml").read_text())["run-name"] == wc.RUN_NAME


# ---------------- the per-package workflow ----------------
def test_template_conforms_once_rendered_and_pins_exactly_one_commit():
    text = synth.conforming_workflow("b" * 40)
    assert wc.conformance_problems(text) == []
    assert text.count("b" * 40) == 2 and "__ORCHESTRATOR_SHA__" not in text


@pytest.mark.parametrize("mutation,expect", [
    (lambda t: t.replace("on:\n  workflow_dispatch:", "on:\n  push:\n  workflow_dispatch:"), "triggers must be exactly workflow_dispatch"),
    (lambda t: t.replace("on:\n  workflow_dispatch:", "on:\n  schedule:\n    - cron: '0 0 * * *'\n  workflow_dispatch:"), "triggers must be exactly workflow_dispatch"),
    (lambda t: t.replace("build-worker.yml@" + "a" * 40, "build-worker.yml@main"), "pinned to a full commit SHA"),
    (lambda t: t.replace("menta-linux/orchestrator", "evil/orchestrator"), "pinned to a full commit SHA"),
    (lambda t: t.replace("    with:", "    secrets: inherit\n    with:"), "may only use"),
    (lambda t: t.replace("    with:", "    permissions:\n      contents: write\n    with:"), "may only use"),
    (lambda t: t.replace("permissions:\n  contents: read", "permissions:\n  contents: write"), "permissions must be exactly"),
    (lambda t: t.replace("  workflow_dispatch:\n    inputs:", "  workflow_dispatch:\n    inputs:\n      publish:\n        required: false\n        type: string"), "inputs must be exactly"),
    (lambda t: t.replace("run-name: menta-build ${{ inputs.candidate_id }}", "run-name: build"), "run-name"),
    (lambda t: t.replace("      orchestrator_sha: " + "a" * 40, "      orchestrator_sha: " + "c" * 40), "must equal the commit pinned"),
    (lambda t: t + "  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh release create x\n", "exactly one job"),
    (lambda t: "not: [valid", "not valid YAML"),
])
def test_non_standard_workflows_are_detected(mutation, expect):
    problems = wc.conformance_problems(mutation(synth.conforming_workflow()))
    assert any(expect in p for p in problems), problems


def test_the_legacy_publishing_workflow_of_the_old_checkout_do_not_conform():
    legacy = Path("/home/ksoke/projects/packages-old/pkg-mate-desktop-old/.github/workflows/build.yml")
    if not legacy.exists():
        pytest.skip("legacy checkout not present")
    problems = wc.conformance_problems(legacy.read_text())
    assert any("triggers" in p for p in problems) and any("custom steps" in p for p in problems)


# ---------------- artifacts / apt repository workflows (templates; pinned to an orchestrator commit when rendered) ----------------
TPL = {n: ROOT / "templates" / n for n in ("artifacts/accept.yml", "artifacts/promote.yml", "apt/publish.yml")}


def tdoc(n):
    return yaml.safe_load(TPL[n].read_text())


def tsteps(n):
    return [s for j in tdoc(n)["jobs"].values() for s in j["steps"]]


@pytest.mark.parametrize("n", list(TPL))
def test_repo_workflows_are_pinned_serialized_and_free_of_expression_injection(n):
    for s in tsteps(n):
        if "uses" in s:
            assert re.search(r"@[0-9a-f]{40}$", s["uses"]), s["uses"]
        if "run" in s:
            assert not re.search(r"\$\{\{\s*(inputs|github\.event|secrets|vars)\.", s["run"]), (n, s["run"][:100])
    assert "__ORCHESTRATOR_SHA__" in TPL[n].read_text() and "pull_request" not in TPL[n].read_text()
    assert tdoc(n)["concurrency"]["cancel-in-progress"] is False


def test_accept_validates_its_input_first_serializes_state_and_never_touches_stable():
    d = tdoc("artifacts/accept.yml")
    assert d["concurrency"]["group"] == "artifacts-state" and d["permissions"] == {"contents": "write"}
    assert "sha256:[0-9a-f]{64}" in tsteps("artifacts/accept.yml")[0]["run"]
    text = TPL["artifacts/accept.yml"].read_text()
    assert "git add channels.json snapshots history.jsonl builds" in text and "promote" not in text.replace("accept", "")


def test_promotion_is_manual_reviewed_dry_run_by_default_and_shares_the_state_lock():
    d = tdoc("artifacts/promote.yml")
    job = d["jobs"]["promote"]
    assert job["environment"] == "stable-promotion" and d["concurrency"]["group"] == "artifacts-state"
    assert on(d)["workflow_dispatch"]["inputs"]["confirm"]["default"] is False and set(on(d)) == {"workflow_dispatch"}
    assert "--confirm" in TPL["artifacts/promote.yml"].read_text() and 'CONFIRM" = "true"' in TPL["artifacts/promote.yml"].read_text()


def test_apt_publisher_is_a_pure_self_repairing_publisher_with_a_post_deployment_check():
    d = tdoc("apt/publish.yml")
    assert d["permissions"] == {"contents": "read", "pages": "write", "id-token": "write"}
    assert on(d)["schedule"] == [{"cron": "*/30 * * * *"}] and "workflow_dispatch" in on(d)
    text = TPL["apt/publish.yml"].read_text()
    assert "--deployed-url" in text and "gpgv --keyring" in text and "build-repo" not in text and "trusted=yes" not in text
    env_secret = [s for s in tsteps("apt/publish.yml") if s.get("env", {}).get("APT_GPG_PRIVATE_KEY")]
    assert env_secret and "secrets.APT_GPG_PRIVATE_KEY" in env_secret[0]["env"]["APT_GPG_PRIVATE_KEY"]


# GitHub rejects a workflow file whose expressions call a function it does not have (the whole run fails before starting, with no job and no log).
GITHUB_FUNCTIONS = {"contains", "startsWith", "endsWith", "format", "join", "toJSON", "fromJSON", "hashFiles", "success", "failure", "always", "cancelled"}


def test_every_expression_function_exists_in_github_actions():
    import re
    files = [*WORKFLOWS.values(), *(ROOT / "templates").rglob("*.yml")]
    bad = {}
    for f in files:
        for expr in re.findall(r"\$\{\{(.*?)\}\}", f.read_text(), re.S):
            used = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", expr)) - GITHUB_FUNCTIONS
            if used:
                bad[f.name] = sorted(used)
    assert bad == {}, bad


def test_the_workflow_file_name_is_derived_from_the_full_workflow_ref():
    import subprocess
    text = WORKFLOWS["build-worker.yml"].read_text()
    snippet = next(l for l in text.splitlines() if '--workflow "' in l)
    expr = snippet.split('--workflow ', 1)[1].split(" \\")[0]
    for ref, want in (("menta-linux/pkg-x/.github/workflows/build.yml@refs/heads/master", "build.yml"),
                      ("menta-linux/pkg-x/.github/workflows/build.yml@refs/heads/feature/a-b", "build.yml")):
        out = subprocess.run(["bash", "-c", f"echo {expr}"], capture_output=True, text=True, env={"GITHUB_WORKFLOW_REF": ref, "PATH": "/usr/bin:/bin"}).stdout.strip()
        assert out == want, (ref, out)


def test_state_is_restored_from_the_newest_artifact_of_a_weekly_or_reconcile_run(tmp_path):
    import subprocess
    for wf in ("weekly.yml", "reconcile.yml"):
        assert any(s.get("run") == "scripts/restore-state.sh" for s in steps(load(wf)))
    # a fake gh: the newest artifact belongs to some other workflow (e.g. planted by a pull request build), the next one to a weekly run
    (tmp_path / "gh").write_text("""#!/usr/bin/env bash
case "$*" in
  *actions/artifacts*) printf '2026-01-01T00:00:01Z 1\\n2026-01-01T00:00:03Z 3\\n2026-01-01T00:00:02Z 2\\n' ;;
  *actions/runs/3*) echo .github/workflows/validate.yml ;;
  *actions/runs/2*) echo .github/workflows/weekly.yml ;;
  *actions/runs/1*) echo .github/workflows/reconcile.yml ;;
  "run download "*) exit 0 ;;
esac
""")
    (tmp_path / "gh").chmod(0o755)
    out = subprocess.run(["bash", str(ROOT / "scripts/restore-state.sh")], cwd=tmp_path, capture_output=True, text=True,
                         env={"PATH": f"{tmp_path}:/usr/bin:/bin", "GH_REPO": "o/r"})
    assert out.stdout.strip() == "restored state from run 2", out.stdout + out.stderr


def test_the_scheduled_weekly_run_dispatches_but_only_when_production_is_on():
    text = WORKFLOWS["weekly.yml"].read_text()
    assert "DISPATCH: ${{ github.event_name == 'schedule' || inputs.dispatch }}" in text
    script = next(s["run"] for s in steps(load("weekly.yml")) if s.get("name") == "Weekly run")
    assert '"$DISPATCH" = "true" ] && [ "$PRODUCTION" = "true"' in script           # the production variable still gates every remote write
    wait = next(s for s in steps(load("weekly.yml")) if str(s.get("name", "")).startswith("Wait for the workers"))
    assert "reconcile.yml" in wait["run"] and "MENTA_CI_PRODUCTION" in wait["if"]


def test_every_target_channel_and_base_is_accepted_by_every_schema():
    """A channel or base added in policy but missing from one schema enum only fails once real data reaches that document."""
    import json
    from menta_ci.targets import load_targets
    schemas = ROOT / "src/menta_ci/schemas"
    load_ = lambda n: json.loads((schemas / n).read_text())
    targets = load_targets(ROOT / "policy").values()
    auth = load_("authorization.schema.json")["properties"]["dependency_snapshot"]["properties"]["menta_channel"]["properties"]["channel"]["enum"]
    cand = load_("candidate.schema.json")["properties"]["target"]["enum"]
    art = load_("artifacts.schema.json")["$defs"]
    for t in targets:
        assert t.channel in auth, t.channel
        assert t.base in cand and t.base in art["build"]["properties"]["target"]["enum"] and t.base in art["snapshot"]["properties"]["base"]["enum"], t.base
        assert t.channel in art["channels"]["properties"]["channels"]["properties"], t.channel
