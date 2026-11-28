# Phase 4 report — central weekly workflow, worker, authorization, dispatch, reconciliation

**Remote changes: none.** Nothing was pushed, committed, dispatched or published. GitHub was read through public pages and read-only API calls only (release
metadata, action commit SHAs). The `GitHubTransport` exists and is unit-tested against a fake HTTP layer, but it refuses to run unless `allow_remote=True`
and the CLI refuses without an explicit `--allow-remote`; no remote workflow was ever triggered.

## What exists
| Component | File | Behaviour |
| --- | --- | --- |
| Authorization | `authorization.py`, `schemas/authorization.schema.json` | Ed25519-signed, content-addressed record binding repository, workflow, **packaging commit, source SHA-256, policy digest, target, architecture, build environment, version, dependency snapshot (archive digest + pool digests) and the digest of the preflight evidence**; 48 h expiry; write-once store |
| State | `store.py` | atomic JSON records under an exclusive lock; compare-and-swap transitions; one live dispatch per candidate; dedupe key; quarantine of a changed upstream asset |
| Weekly run | `weekly.py`, `.github/workflows/weekly.yml` | discover → decide → preflight → authorize → (dispatch) → reconcile; per-candidate isolation; dependency waves, deferral, blocking |
| Worker | `worker.py`, `.github/workflows/build-worker.yml`, `templates/pkg-build.yml` | refuses anything not exactly authorized; builds the single authorized environment; writes an immutable bundle plus a result record |
| Dispatch | `dispatch.py`, `transport.py` | claim-then-call; inputs are identifiers only; correlation by `run-name`; mock, local-isolated and guarded GitHub transports |
| Reconciliation | `reconcile.py`, `.github/workflows/reconcile.yml` | finds runs by name over every page; verifies the bundle against the *stored* authorization; duplicates must agree byte-for-byte; stale runs ignored; then final gates |
| Conformance | `workflow_conformance.py` | a package repo is dispatchable only if its `build.yml` is structurally the standard thin workflow |
| Package-local metadata | `menta_toml.py`, `debian/menta-ci.toml` | explicit snapshot policy, per-package backports forbid/approve |

## Requirements → evidence
| Requirement | How it is enforced | Tests |
| --- | --- | --- |
| Only the orchestrator authorizes production builds | only `weekly.py` calls `authorization.issue`; the worker needs the signature; the key exists only in the protected `orchestrator` environment | `test_store_and_authorization`, `test_worker_refusals`, `test_workflows::test_secrets_exist_only_in_the_protected_orchestrator_environment` |
| Package repos never discover updates | the standard workflow has **only** `workflow_dispatch`; legacy workflows (push, schedule, release publishing, custom steps) are rejected at enrollment | `test_non_standard_workflows_are_detected` (12 mutations), legacy repos verified non-conforming |
| Failed/inconclusive preflight prevents dispatch | `check_preflight`: any FAIL/REVIEW/INFRA_ERROR **or a required gate that did not run** blocks authorization | `test_failed_inconclusive_or_incomplete_preflight_cannot_be_authorized`, `test_failed_or_inconclusive_preflight_never_authorizes_or_dispatches` |
| Authorizations bind exact inputs | every bound field is compared with what the worker independently has | 9 parametrized mismatch tests + worker refusal tests |
| Duplicate dispatches / stale results | one live dispatch (CAS), 8-thread race has one winner; identical duplicate runs accepted once, differing ones quarantined; runs outside the authorization window ignored; replayed results change nothing | `test_concurrent_claims…`, `test_identical_duplicate_runs…`, `test_runs_outside_the_authorization_window_are_stale`, `test_unknown_stale_and_already_reconciled_results_are_ignored` |
| Independent packages progress | per-candidate `try/except`; failed prerequisite blocks only its dependents; in-flight prerequisite defers only its dependents | `test_an_unrelated_failure_or_crash…`, `test_dependents_are_blocked…`, `test_dependents_wait…` |
| Automatic discovery of valid repos | repos enumerated and judged from their own metadata; a repo that appears next week is picked up with no code change | `test_new_valid_repo_is_picked_up_without_any_orchestrator_change…` |
| Package-specific maintenance stays in the package repos | exceptions, snapshot policy and backports approvals are in `debian/menta-ci.toml`; the runtime contains no package names (mechanically checked) | `test_policy_invariants` |

## Tests executed in this phase
* Offline: `test_store_and_authorization` (21), `test_dispatch_reconcile` (37), `test_weekly` (21), `test_worker_refusals` (14), `test_workflows` (29), `test_plan` (7).
* **Real infrastructure, all local** (`test_phase4_e2e_real.py`, 4 tests, 3m41s): real `uscan` discovery through the repaired watch → real sbuild preflight → signed
  authorization → dispatch to the isolated local worker (a clean-environment subprocess running the real `menta_ci.worker`, real sbuild) → reconciliation with the full
  final gate → `VERIFIED` (history `DISCOVERED → VALIDATING → AUTHORIZED → DISPATCHED → BUILT → VERIFIED`); next week with unchanged inputs does nothing; an unauthorized
  manual dispatch builds nothing.

## Failures found and fixed in this phase
1. `uscan --report` prints a text preamble before its XML → every package with a newer upstream looked like "uscan error" (`test_report_preamble_before_the_xml_is_ignored`).
2. Unauthenticated GitHub API quota (60/h) was exhausted by ordinary use; on shared CI runner IPs it would break weekly discovery. All ten MATE watch files now read the public
   releases page and derive the asset URL (no API call), verified against real upstream for all 17 repos.
3. With a tag-based watch uscan saved the asset as `v1.29.3`; archive format is now detected from magic bytes, not the file name.
4. Fixed mock timestamps were (correctly) judged *stale* by the reconciler; the local transport uses the real clock.
5. The first weekly workflow called `weekly --org …` which the CLI could not do: a read-only, SHA-pinned clone (`discovery.clone_repos`) now exists; the token travels in a header, not a URL.
6. `BLD-001` (patch gate) is legitimately not applicable for packages without patches; it was blocking authorization of such packages. Only that gate may be N/A.
7. Legacy per-package workflows would have been dispatched to; enrollment now verifies the workflow structurally.
8. Test-fixture candidate ids collided in the 16-character correlation name; real ids are hashes, fixtures now use hashes.

## Remaining limitations (honest)
* **No remote execution was exercised.** The GitHub workflows are parsed and structurally checked (pinned SHAs, least privilege, no secret/expression injection, correlation names
  equal to the reconciler's) but have never run on GitHub; `act`/`actionlint` are not installed.
* State persistence between workflow runs is an `orchestrator-state` artifact (90-day retention): a stop-gap until the Phase 6 `artifacts` manifests. A run missed for more than 90 days loses state.
* The worker cannot fetch **snapshot** sources (git-mode watches) — the authorized URL must be an upstream https release asset. Snapshot packaging needs orchestrator-hosted source
  artifacts (Phase 6 storage). 4 of the direct consumers of mate-desktop are in this class.
* The worker does not enforce `archive_digest` equality (the Debian archive moves; there is no immutable snapshot of it here). It enforces pool digests exactly; the orchestrator re-verifies
  the build environment against the archive after the fact (`BLD-002`, REVIEW if packages already left the index).
* `final_gate` cannot compare predicted ownership for worker bundles (the pre-split tree is not in the bundle); ownership is judged in preflight.
* Verified prerequisite staging uses sbuild's `--extra-package` pool, not a signed APT repository (an internal sbuild repository is trusted by construction).
* None of the 17 current `pkg-*` build workflows conforms; **no repository is dispatchable until each is migrated** (Phase 8, needs your approval).

## Decisions requiring maintainer approval
1. Migrate each `pkg-*` `build.yml` to the standard thin workflow (and a separate `dev.yml` if non-publishing push checks are wanted), pinned to an orchestrator commit.
2. Create the GitHub App, the protected `orchestrator` environment, the signing keypair, and the repo variables (`MENTA_CI_APP_ID`, `MENTA_CI_PUBLIC_KEY`, `MENTA_CI_AUTH_BASE_URL`, `MENTA_CI_PRODUCTION`).
3. Where authorization records are hosted (anything read-only over https works; they are self-authenticating).
4. Whether Menta-own projects without upstream (`pkg-polo`, `pkg-rojo`, `pkg-menta-plymouth`) get `debian/menta-ci.toml` or stay outside automation.
