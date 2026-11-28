# Phase report: 0 (inventory), 1 (core contracts), 2 (structural validators) — vertical slice

**Remote changes: none.** Nothing was pushed, created, renamed, published or dispatched. The only network
access was read-only HTTPS GETs of two public upstream release tarballs. Nothing is committed to git.

## Phase 0 — current state (local, observed)
- `/home/ksoke/projects/packages` holds 20 `pkg-*` checkouts + `apt/`, `artifacts/`, `install-menta.sh`, `test-packages.sh`.
  The plan also lists `pkg-picom`, `pkg-mate-clipman`, `pkg-mate-appmenu`, `pkg-mate-wacom`, `pkg-menta`, which are **not** checked out
  locally; they were not inspected. GitHub-side inventory (releases, secrets names, Pages, rules) was **not** done.
- `menta-ci discover --local .`: 17 enrolled; 3 NOT enrolled (`pkg-menta-plymouth`, `pkg-polo`, `pkg-rojo`: no `debian/watch`
  or `debian/menta-ci.toml`). Reported, not dispatched.
- `pkg-mate-desktop` is at `1.29.1-1menta2` and ships the protocols inside **`libmate-desktop-dev`** via a downstream patch.
  Consequence shown below: moving it to 1.29.3 unchanged is a PKG-004 FAIL.
- Salsa inventory / selection report / backup+migration checklist: **not done** (needs owner decisions).

## What was built (`orchestrator/`)
`results.py` (result protocol + JSON Schema), `candidate.py` (candidate ID / policy digest), `debian.py` (python-debian, `dpkg --compare-versions`),
`discovery.py` (local + paginated read-only GitHub enumeration, enrollment checks), `ownership.py` (**real** `dh_install` + `dh_missing`
on a pre-split install tree; replays explicit `execute_*` hooks; refuses `override_dh_install`/`override_dh_auto_install` with REVIEW),
`detectors/` (ELF, protocol component via real `pkg-config`), `validators/ownership_rules.py` (PKG-001, PKG-004, PKG-006), `engine.py`, `cli.py`.
Runtime contains no package names (enforced by a test) and no AI dependency (enforced by a test).

## Proof run — real mate-desktop 1.29.2 / 1.29.3, built with the packaging's options (gtk-doc, introspection, wayland), meson-installed to DESTDIR
Same orchestrator code for every row; only the packaging under test changes.

| Case | Verdict | Evidence |
| --- | --- | --- |
| 1.29.2 + clean packaging | PASS | PKG-004 NOT_APPLICABLE (no protocol component exists) |
| 1.29.2 + today's Menta packaging | REVIEW (ENG-001) | `dh_install` cannot find the protocol dir 1.29.2 never installs |
| 1.29.3 + clean packaging | **FAIL** PKG-001 + PKG-004 | 3 unowned: the `.pc` and two XML files |
| 1.29.3 + broad `usr/share/pkgconfig/` glob | **FAIL** PKG-001 + PKG-004 | XML unowned; `.pc` swallowed by the dev package |
| 1.29.3 + today's Menta packaging | **FAIL** PKG-004 (PKG-001 PASS) | owned by `libmate-desktop-dev` (Arch: any, ships headers) even though build and `dh_missing` are clean |
| 1.29.3 + `Architecture: all` `mate-wayland-protocols` package | **PASS** | |
| Same real tree, component renamed `acme-protos` | FAIL in dev / PASS when split | rule is name-independent |

Tests: `38 passed` with the real trees (`MENTA_REAL_STAGING_DIR`, `MENTA_PKG_DEBIAN`); `29 passed, 7 skipped` without them (skips are not passes).
Mutation check: 8 deliberate breakages of the validators — 3 initially survived, were closed with isolating tests, all 5 sub-rule mutants now die.

## Not done (do not read as passing)
Phase 2 remainder: PKG-002/003/005/007/008/009/010, ABI/symbols, GSettings semantic diff and dconf migration. Real **upgrade** test from the
shipped Menta baseline (needs the `.deb`s and `piuparts`/`autopkgtest`; `abidiff` is not installed). Phases 3–9: sbuild probe/build engine,
Backports fallback, dependency DAG, dispatch/authorization, artifacts/channels, signed APT, migration. The staging trees came from a host
meson build, not sbuild-on-trixie, so they prove the detection logic, not trixie build correctness.

## Decisions for the owner
1. Fix for `pkg-mate-desktop` on 1.29.3 is to add an `Architecture: all` `mate-wayland-protocols` package (the passing variant is in `tests/fixtures/variants.py`),
   drop the downstream Wayland patch once 1.29.3 contains it, and add `Breaks/Replaces` on `libmate-desktop-dev` — I did **not** edit `pkg-mate-desktop`.
2. Confirm `amd64` only and the three-target model before building Phase 3.
3. Approve the three non-enrolled repos' upstream metadata (add `debian/watch` or `debian/menta-ci.toml`).
