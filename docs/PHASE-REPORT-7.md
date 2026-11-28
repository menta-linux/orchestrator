# Phase 7 report — signed, manifest-driven APT publisher and client setup

**Remote changes: none** (no push, no Pages deployment, no workflow run). The VM test remains skipped by decision.

## What exists
`apt_publisher.py` + `policy/apt.toml`: `menta-ci`'s publisher renders `dists/{stable,staging,unstable}` (Packages, .gz, .xz, by-hash, Release, **InRelease**, **Release.gpg**), `pool/<base>/main/<prefix>/<source>/…`, the public key (`menta.gpg`, `menta.asc`), a generated `setup.sh`, a status page, and `generation.json` — from **`channels.json` only**. It never builds, discovers or chooses.

## Rules enforced (17 unit tests, 8 mutation checks killed; 6 real-apt tests)
| Rule | Enforcement |
| --- | --- |
| Signing is mandatory | no key / empty key → hard failure; a key whose fingerprint is not the expected `4A6E90EA…F75F` → hard failure; no unsigned fallback, no `[trusted=yes]` anywhere |
| Every asset verified | each asset is fetched and SHA-256 checked; a missing, partial or altered asset fails the whole publication |
| Independent verification before deploy | `verify_site`: gpgv of InRelease **and** Release.gpg against the published key, InRelease == Release, every index hash, every pool file vs its Packages entry; catches tampered index, tampered pool file, unsigned suite, altered Release, substituted key, and a validly signed but *different* InRelease |
| Atomic switch, old deployment survives | site built in a private directory, verified, then `current` symlink replaced atomically; any failure leaves the previous site and `deployed.json` untouched, no half-built directory left |
| Stale runs | a run for a generation older than the deployed one is refused; `desired` vs `deployed` is recorded and visible |
| Cached indices keep working | the previous generation's pool files are retained, so a client holding old indices can still download (proved with a real apt client) |
| No pool collisions | separate pools per Debian base (`pool/trixie`, `pool/sid`) |
| Deterministic | same inputs and clock → byte-identical Packages/Release |
| Client setup | channel↔base pairing enforced (stable/staging only on trixie, unstable only on sid; **testing is not sid**; non-Debian refused), key fingerprint checked before it is installed, `--with-backports` adds only a NotAutomatic pin at priority 100 and is never default |

## Real apt client (rootless trixie chroot, `test_apt_client_real.py`, 6 passed, 30 s)
signed `apt update` + `apt install`; upgrade 1.0 → 1.1 across generations; install of the old version from **cached old indices** after the site moved on; and the client **refuses** a tampered index, an unsigned repository and a repository signed by a different key (nothing installed); setup refuses the sid channel on trixie.

## Defects found by the tests
a fixed test clock made a `Release` "not valid yet" (apt correctly refused it — real runs use the real clock); my assertion forbidding the word "trusted" tripped on the script's own comment; one mutation survived because a signed-but-different InRelease was untested (test added).

## Not done / limitations
* **The `apt` repository itself is unchanged:** it still contains the legacy `build-repo.sh`, `setup.sh`, `tools/promote.sh` and an unsigned-capable `publish.yml`. The new publisher is a library + CLI in the orchestrator; the replacement `publish.yml` (checkout the `artifacts` manifests, run `menta-ci publish`, upload the verified site as the Pages artifact, serialized) is **not written** — it changes the repository that serves your live site, so it needs your go-ahead.
* No Pages deployment, no post-deployment HTTP check (the Plan's "check signed metadata and installability after deployment" needs a real deployment).
* `menta-ci publish` is not yet a CLI command (only the function); asset hosting is still open (Phase 6 decision 1).
* Single architecture (amd64); `Valid-Until` is not set (clients accept an arbitrarily old signed Release); no key rotation procedure.
* Pages size/bandwidth limits are not evaluated.

## Decisions for the owner
1. Approve replacing the `apt` repo's legacy publish workflow and scripts.
2. Whether Release files should carry `Valid-Until` (stronger against replay, but a stalled publisher makes clients fail updates).
3. Where the signing key lives for CI (currently the repo secret `APT_GPG_PRIVATE_KEY`; the Plan prefers a protected environment).
