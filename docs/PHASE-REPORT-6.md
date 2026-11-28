# Phase 6 report — artifact layer (immutable builds/snapshots, authoritative channels, promotion)

**Remote changes: none.** Everything ran on a local directory that mirrors the `artifacts` repository layout. The VM smoke test was skipped at the owner's request.

## What exists (`artifacts_layer.py`, `accept_flow.py`, `schemas/artifacts.schema.json`, 3 CLI commands)
| Piece | Behaviour |
| --- | --- |
| `builds/<id>.json` | immutable (write-once) manifest of a VERIFIED worker bundle: identities from the `.deb` control data (never file names), SHA-256 and URI per file, evidence, build- and runtime-backports; debug-symbol packages excluded |
| `snapshots/<s-hash>.json` | immutable, content-addressed **complete** package set; `previous` link; per-package build provenance; validation evidence |
| `channels.json` | the only mutable pointer file: `generation`, `stable`/`staging`/`unstable` → snapshot; schema-validated |
| `history.jsonl` | append-only audit trail of every pointer move (actor, from, to, evidence) |
| `deployed.json` | what the publisher actually deployed → "pending" is visible, stale publications are refused |
| status page | `index.html` + `packages.json` rendered from the manifests only (no hard-coded package table) |

## Rules enforced (each has a test; 7 mutation checks all killed)
* **Routing:** a trixie build can only advance `staging`, a sid build only `unstable`; **nothing automatic ever touches `stable`.**
* **Complete snapshots:** accepting a build replaces *only its own source*; unrelated sources are preserved; obsolete binaries of the replaced source are removed unless a deliberate `retain` transition keeps them; a binary cannot silently change owning source; versions never go backwards; the same version with different bytes is refused.
* **Validate the exact candidate:** the validator receives the merged snapshot (every asset fetched and digest-checked, whole set installable together) *before* any pointer moves; FAIL/REVIEW/INFRA_ERROR leaves every pointer, and the snapshot store, unchanged.
* **No lost updates:** 8 concurrent acceptances → all 8 sources present, 8 distinct history entries; if the channel moved during validation the merge is redone on the new content and **revalidated** (never a blind overwrite); accepting the same build twice is a no-op.
* **Promotion:** only `stable`, only an exact snapshot that previously ran in `staging` (an older tested snapshot can be promoted after staging advanced), only a trixie-based snapshot (independent check from the staging-history check), never a downgrade, needs actor + evidence, `--confirm` required (dry run by default), idempotent; no rebuild, the stored bytes are the tested bytes.
* **Integrity:** `verify_snapshot` detects tampered content, missing builds, base mismatch, duplicate identities, missing assets and a broken `previous` chain.

## Real run (local)
The real mate-desktop 1.29.3 bundle (7 binary packages): manifest → whole-set validation against the signed trixie indices (REPO-001/002/003 PASS) → `staging` = `s-7e1f2c13a96d12c8`; `stable` stayed empty; `menta-ci promote` dry run, then `--confirm`, moved `stable` to exactly that snapshot (generation 2); an unknown snapshot id is refused.

## Defects found by the tests (fixed)
raw `FileNotFoundError` for an unknown snapshot id; re-accepting a build created a new snapshot (the merge recorded the old one as `previous`); an empty never-deployed store reported "deployment pending"; the "sid can never be stable" rule was masked by the staging-history check (now tested in isolation).

## Not done / limitations
* The `artifacts` repository workflows (`accept.yml`, serialized acceptance; `promote.yml`, manual dispatch; `reconcile.yml`, repair of interrupted publication) are **not written**: the logic exists as library + CLI, the GitHub wrappers do not.
* Binary assets are referenced by URI; where they are stored (immutable GitHub Releases per build) and uploading them is not implemented. The current `.deb` releases (`latest`, `latest-trixie`) are on the `-old` repos.
* `weekly`/`reconcile` do not yet call `accept_verified_bundle` automatically after `VERIFIED` (the function and CLI exist).
* One architecture (amd64) per snapshot identity; multi-arch publication would need a per-arch merge test.
* The previous `testing` channel is not migrated (Plan: only if proven compatible).

## Decisions for the owner
1. Where immutable assets live (one GitHub Release per build in `artifacts` is the Plan's suggestion).
2. Whether to write the three `artifacts` workflows now (they only wrap the tested library).
3. Promotion policy: who may run `promote` (a protected environment with a required reviewer is the natural fit).
