# Phase 5 report — final validation (install / upgrade / settings / autopkgtest / reverse deps / whole set / VM)

**Remote changes: none** (nothing pushed, committed, dispatched or published). Read-only downloads: the published `latest-trixie` Menta packages (the upgrade baseline) and upstream tarballs.
All tests ran rootless (user namespaces, no sudo). Candidate under test: the corrected `pkg-mate-desktop` working tree (1.29.3-1menta1~deb13), built by the real pipeline.

## Executed, with real results
| Check | Result | How |
| --- | --- | --- |
| **Upgrade from the real published Menta baseline** (`1.29.1-1menta2~deb13`, where `libmate-desktop-dev` owned the protocol files) | **PASS** | UPG-001..005: baseline installs; apt upgrade clean; `dpkg --audit` empty; `apt-get check` clean; the 3 moved files are owned by `mate-wayland-protocols`; no orphans; pkg-config and schemas valid |
| Partial upgrades (only the giver / only the receiver / receiver with the giver **held**) | **PASS** with the real `Breaks`/`Replaces` | UPG-004 |
| **Same upgrade with `Replaces`/`Breaks` stripped** (negative control on the real packages) | **FAIL as it must** (`dpkg: trying to overwrite … also in package libmate-desktop-dev`) | and the full-upgrade case still passes, because apt unpacks the old owner first: the relations only protect partial/held/dpkg-level upgrades, which is exactly what UPG-004 tests |
| User settings across the upgrade (MIG-002) | **PASS**: 117 non-default values across 20 schemas read back unchanged | isolated dconf; negative controls: removed key → REVIEW, retyped key → FAIL |
| piuparts (rootless) install+purge, install-remove-install | **PASS** | PRT-001 |
| piuparts install-purge-install | `INFRA_ERROR`: tool limitation (it cannot resolve the set's own exact-version dependencies from the archive) | covered instead by UPG-006 |
| Purge → no leftovers → reinstall (UPG-006) | **PASS** (7 packages, 234 paths, no new unowned file) | negative control: a postinst-generated file is caught |
| autopkgtest (central generic smoke test, rootless) | **PASS** over 7 packages / 523 paths (ELF link resolution, pkg-config, strict schemas, XML, `dpkg --audit`) | the test refuses to pass when it tests nothing (a vacuous pass was found and fixed) |
| Reverse dependencies | `caja 1.29.1`, `marco 1.29.1`, `mate-panel 1.29.2` **rebuild against the candidate and pass the gates** | real sbuild, prerequisites supplied as verified debs |
| Whole-set validation (REPO-001..003) over candidate + published prerequisites + rebuilt consumers | **PASS**: 33 binary packages installable together, no duplicate identities, no undeclared file sharing | dose + dpkg |
| Deep stage on the real bundle (`deep_gate`) | all of the above in one run, 264 s | `run_deep.py` |

## NOT completed (do not read as passing)
* **VM desktop smoke test:** the engine, fixture and judge are implemented and unit-tested (11 tests). A real KVM boot ran the upgrade of the real installation **inside the VM
  successfully** (apt, `dpkg --audit`, owners), and, after fixing a harness bug (no `$HOME` made `libICE` dereference NULL, which also crashed the *unupgraded* control), the MATE
  session visibly started (settings daemon, panel and applets). The last runs stalled; **no complete VM verdict exists**. Skipped at your request.
* **`mate-media 1.29.0` reverse-dependency rebuild:** reported `FAIL` by `PKG-002` (a plugin library "owned by no package"). It compiled; its custom `override_dh_install` moves a library to
  another directory, which the ownership-from-built-packages fallback can only trace by unique file name. Not yet decided whether this is a tool limitation (most likely) or a packaging issue.
* **Four direct consumers cannot be tested:** `mate-settings-daemon`, `mate-control-center`, `mate-power-manager` (git-snapshot versions) and `mate-notification-daemon` (no upstream release of
  its packaged version) have no fetchable release tarball; `polo` is a Menta-only project with no upstream metadata. They are reported `REVIEW`/`INFRA_ERROR`, never silently skipped.
* The **final complete re-run with every opt-in suite on** was *not* repeated after the Phase 4/5 changes (the earlier one: 152 passed). Current state: offline suite **296 passed, 41 skipped**;
  the individual real suites passed when run: Phase 4 e2e 4/4, upgrade engine 13/13, mate-desktop fixture 10/10.
* Wayland sessions: not applicable (no supported Wayland session exists).

## Defects found by running the real thing (all fixed, each with a test; see `REGRESSIONS.md`)
vacuous smoke test; purge test that only inspected payload paths and then blamed dependencies' maintainer-script files; apt masking a missing `Replaces`; serial console dropping VM output
at power-off; ext4 image needing device nodes; `sync-in` needing an existing directory; sparse image copied non-sparse into a tmpfs (filled `/tmp`); validators giving up on every package that
overrides `dh_install`; lock check ignoring the prerequisite pool; the VM module hard-coding MATE component names (moved to a fixture `policy/vm/session-mate.toml`, enforced by `test_policy_invariants`).

## Decisions requiring maintainer approval
1. Whether the VM smoke test must be finished before Phase 6 (needs another debugging round; the guest stalls under load).
2. `mate-media`: accept the ownership fallback limitation or ask for a package-local ownership declaration.
3. Snapshot-packaged consumers: host orchestrator-built snapshot tarballs (Phase 6 storage) so they can be rebuilt and tested.
4. Commit the local packaging work yourself (watch repairs in 13 repos, the `pkg-mate-desktop` split, `debian/menta-ci.toml` in `pkg-mate-power-manager`); I made no commits.
