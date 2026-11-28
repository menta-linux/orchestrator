# Phase report: 2 (remainder) and 3 (target builds)

**Remote changes: none.** Nothing was pushed, created, renamed, published or dispatched; nothing is committed. Network use was read-only:
Debian archive indices/packages (apt, sbuild, mmdebstrap), `uscan` queries and two GitHub release tarballs. The real `pkg-*` checkouts were only
read; candidate builds ran from scratch git repos made from them.

## Phase 2 remainder — implemented and exercised
| Rule | What it checks | How it was proven |
| --- | --- | --- |
| PKG-002 | SONAME objects: runtime owner, `lib*.so` in a `-dev` that Depends on it, SONAME-derived name, private plugins by path | compiled libraries (gcc) incl. negative controls; real libmate-desktop |
| PKG-003 | every path a `.pc` references exists and is owned consistently with the module file | synthetic + real |
| PKG-005 | applicable packages ship files (or are dependency-only), `Architecture: all` ships no ELF, arch-restricted packages are N/A | synthetic |
| PKG-007 | files moving between packages need `Replaces` (FAIL) and `Breaks/Conflicts` (REVIEW) | synthetic + **real shipped-Menta baseline -> new package**: FAIL, REVIEW, PASS as relations are added |
| PKG-008 | new public interface landing in a package that owned none | synthetic; new header in an existing library is *not* flagged |
| ABI-001 | `abidiff` with public headers on real DWARF; removed/retyped symbol under same SONAME = FAIL; no debug info = REVIEW; SONAME bump = REVIEW | compiled libs; real 1.29.2 -> 1.29.3 (compatible additions, rc 4) |
| ABI-002 | `dpkg-gensymbols` at the packaging's *own* configured check level | real: matches; removing one symbol line -> FAIL |
| SCH-001 | strict compile incl. overrides; semantic diff through Gio (added/removed/retyped/narrowed/enum/default) | synthetic + real (+10 keys, nothing removed) |
| MIG-001 | isolated `dbus-run-session` + dconf: expected result, idempotence, host settings untouched | synthetic migration scripts |
| PKG-009 | lintian: policy hard-fail tags; other errors REVIEW unless a same-version baseline shows them already present | real `.deb`s |
| PKG-010 | `.changes`/`.dsc`/`.buildinfo`/`.deb` checksums, versions, distribution, authorized source digest, predicted vs actual package payload | real build output + tamper tests |

## Phase 3 — implemented
`policy/targets.toml` (data, not code) · `targets.py` · `version.py` · `source.py` (verified tarball, safe extraction, pinned clean packaging commit,
per-patch gate) · `archive.py` (InRelease verified with gpgv, Packages checked against signed hashes, build-dependency lock) · `build.py` (one sbuild runner
for probes and workers, clean environment, deterministic failure classification, backports fallback only after a dependency failure) · `graph.py` + `dose.py`
(Debian-aware graph, arch/profile restrictions, graphlib waves, cycles, dose-builddebcheck) · `plan.py` · `pipeline.py` · `states.py`.

## Real results
**Plan on the 20 real checkouts** (`menta-ci plan --target trixie --target sid`): 17 enrolled, 3 not (no `debian/watch`). 3 dependency waves, no cycles.
Build dependencies satisfiable on sid for all 17; on trixie 16 natively and 1 (`mate-control-center`) only with backports (`debhelper-compat (= 14)`
<- `debhelper 14.5~bpo13+1`).

**mate-desktop 1.29.3, real sbuild builds** (packaging variants in scratch git repos):
| Scenario | Result |
| --- | --- |
| today's packaging (downstream patch 0001) | FAIL before any build: `0001_wayland-monitor-info.patch` is already in upstream 1.29.3; the other two patches apply |
| tampered tarball (wrong sha256) | refused before any build |
| patch dropped, no `mate-wayland-protocols` package | the **real** trixie build dies in `dh_missing`; pre-split tree recovered; PKG-001 = the exact 3 paths, PKG-004 FAIL; no worker build, no retry with backports |
| patch dropped + independent package + Replaces/Breaks | trixie `1.29.3-1menta1~deb13`: probe + worker builds BUILT, 463 build deps all from `trixie`, 9 `.deb`s, PKG-010 PASS, lintian 0 E, probe == worker byte-for-byte |
| same inputs on sid | `1.29.3-1menta1`: BUILT, 451 build deps all from `unstable`; separate candidate id |

**Backports strategy, real sbuild:** native success -> no backports attempt; `debhelper-compat (= 14)` -> native `install-deps` failure, then the isolated
backports environment builds it (2 packages from `trixie-backports`, 141 from `trixie`, recorded in BLD-003); an `override_dh_auto_build: false` ->
FAIL with **no** backports attempt; an unsatisfiable dependency -> BLOCKED_DEPENDENCY with both attempts' evidence.

## Defects found by running the real thing (all fixed, each has a regression test)
1. `dh_compress` renames `*.1` -> `*.1.gz`: PKG-010 flagged man pages as missing. 2. CI changelog entry reused the previous date: lintian
`latest-changelog-entry-without-new-date`; now the packaging commit's date. 3. The structural evidence was lost when the real build itself died in
`dh_missing`; the tree is now exported on that failure only (a partial tree from other failures would give false violations). 4. sbuild runs
`--build-failed-commands` inside the chroot; `--post-build-failed-commands` is the host-side hook. 5. An export hook that fails (no `debian/tmp`)
turned a successful build into a failure; export is best-effort now and a missing tree is a REVIEW. 6. apt's resolver cannot satisfy a versioned
*virtual* dependency from NotAutomatic backports; the backports target uses `aptitude`. 7. Unmet-dependency extraction missed apt's output for
virtual packages. 8. An invalid `Packages` stanza (`Architecture: any`) hid in-batch binaries from the solver.

## Findings in the existing repositories (not changed; for the maintainer)
* **9 of 17 `debian/watch` files yield garbage** with uscan (`searchmode=plain` over the GitHub releases JSON returns a blob as the "version"): caja, marco,
  mate-applets, mate-control-center, mate-desktop, mate-media, mate-panel, mate-settings-daemon, mate-utils. mate-fprint and mate-notification-daemon
  find no matching files; mate-redshift and polo-tweaks report `0.0~git...` as "older". The planner reports these as `malformed-watch`/`error`; it neither
  trusts nor repairs them, so **no automatic upstream detection works for those packages until the watch files are fixed**.
* pkg-mate-desktop needs a `mate-wayland-protocols` package and the dropping of patch 0001 for 1.29.3 (the exact working packaging is in `tests/fixtures/variants.py`).
* Versioning consequence: a Menta `-1menta1` build outranks Debian's same-revision `-1`; a Debian `-2` or newer upstream outranks it (tested with dpkg).

## Not done / limits
* Not verified: upgrade/removal/install tests with `piuparts`/`autopkgtest` on the built `.deb`s, reverse-dependency rebuilds, VM desktop smoke tests (Phase 5).
* Backports resolution uses `aptitude`: it may pull *more* than strictly needed; BLD-002/003 record and bound it by suite, but there is no
  per-package approval list yet (owner decision).
* Architecture is amd64 only (proposal still unconfirmed). The "worker" build is a second local sbuild, not a GitHub workflow (Phase 4).
* In-batch binaries in the dose model come from `debian/control` with substvars removed: good enough to find unsolvable build-dependencies, not proof of installability.
* Dependency lock compares against the archive indices fetched before/after the build; it does not replace snapshot.debian.org-style immutability.

## Test accounting (final run)
* default `pytest` (no env): **128 passed, 24 skipped** — the skipped tests are the real-tree and real-build suites; skips are not passes.
* every opt-in suite on (`MENTA_REAL_STAGING_DIR`, `MENTA_PKG_DEBIAN`, `MENTA_RUN_BUILDS=1`): **151 passed in 11 min** (real mate-desktop 1.29.2/1.29.3 trees,
  real sbuild runs in trixie and unstable chroots, backports fallback, 7 end-to-end candidate scenarios). One offline test was added after that run (default run is now 128 passed; the opt-in suites were not re-run after adding it).
* mutation checks of the new code (a deliberate break of one condition, run against its owning test file): **23 of 25 killed**. Survivors: (a) removing the explicit
  `filter="data"` in `safe_extract` is an *equivalent* mutant on Python 3.14 (its default filter is already `data`; the pin protects 3.11–3.13);
  (b) the `.changes Binary` vs `.deb` set check had no test — added, then killed.
* ~2,600 lines of runtime, ~1,700 lines of tests.

## Decisions for the owner
1. **Fix the `debian/watch` files** (9 produce garbage, 2 find nothing, 2 mis-detect snapshots) — nothing downstream of discovery can be automatic for them.
2. Approve the `aptitude` resolver for the backports fallback and decide whether backported packages need a per-package allow-list.
3. Confirm amd64-only and the target model before Phase 4 (workflow/GitHub App design needs them).
4. `pkg-mate-desktop` for 1.29.3: add `mate-wayland-protocols` (+ `Breaks/Replaces` on the old owner), drop patch 0001 — I did not edit it.
5. Accept that `-1menta1` outranks Debian's `-1` of the same upstream (or change the scheme).
6. Disk side effects outside the project: sbuild chroot tarballs in `~/.cache/sbuild/` (≈315 MB), cached Packages indices and the 1.29.3 tarball in `~/.cache/menta-ci/`.
