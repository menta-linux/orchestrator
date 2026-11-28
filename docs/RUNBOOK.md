# menta-ci runbook (local; nothing here pushes, publishes or dispatches unless you add the explicit flags)

```sh
python3 -m venv --system-site-packages .venv && .venv/bin/pip install -e .      # python-debian, apt_pkg, gi come from the distro

.venv/bin/pytest -q                       # offline-safe suite; real-infrastructure suites are SKIPPED (a skip is not a pass)
```

## Opt-in suites (each needs real tools; all run rootless, no sudo)
| Env | Suites | Needs |
| --- | --- | --- |
| `MENTA_REAL_STAGING_DIR=<dir with stage-1.29.2/ stage-1.29.3/>` | `test_mate_desktop_fixture.py` | meson install trees built with the packaging's options (pre-fix packaging is vendored in `tests/fixtures/pkg-mate-desktop-1.29.1-1menta2`) |
| `MENTA_RUN_BUILDS=1` | `test_build_engine_real.py`, `test_candidate_e2e_real.py` | `~/.cache/sbuild/{trixie,unstable}-amd64.tar.zst` (see below), network |
| `MENTA_RUN_BUILDS=1 MENTA_PKG_REPO=<pkg-mate-desktop checkout>` | `test_phase4_e2e_real.py` | as above; the checkout is only read (a scratch snapshot of its working tree is used) |
| `MENTA_RUN_CHROOTS=1` (+ `MENTA_UPGRADE_OLD_DEBS`, `MENTA_UPGRADE_NEW_DEBS`) | `test_upgrade_engine.py` | `mmdebstrap`, user namespaces + `/etc/subuid`, network; the two dirs hold the published baseline and the candidate `.deb`s |
| `MENTA_RUN_VM=1` | `test_vm_smoke_real.py` | `/dev/kvm` writable, `qemu-system-x86_64`, `/sbin/debugfs`, ~6 GB disk in `~/.cache/menta-ci/vm` |

One-time chroots: `mmdebstrap --variant=buildd --arch=amd64 --skip=output/dev --include=ca-certificates {trixie,unstable} ~/.cache/sbuild/{trixie,unstable}-amd64.tar.zst`.

## Commands
| Command | What it does |
| --- | --- |
| `menta-ci keygen --out DIR` | Ed25519 keypair for authorizations |
| `menta-ci discover --local DIR` | enrollment report (metadata + standard workflow) |
| `menta-ci plan --local DIR --target trixie --target sid` | upstream (uscan), dependency waves/cycles, dose solvability, backport candidates, dispatchability |
| `menta-ci validate --packaging DEBIAN --staging TREE --target T` | structural/ABI/schema gates on a pre-split install tree |
| `menta-ci candidate --repo GITREPO [--worktree] --tarball T --sha256 H --upstream V --target trixie --workdir W` | prepare → patch gate → probe → gates → lock → DEP rules → worker build → final gates (`--worktree` validates uncommitted edits through a scratch snapshot) |
| `menta-ci weekly --local DIR --state S --work W --public-key K --private-key P --target …` | dry run: discover, preflight, authorize; `--dispatch --allow-remote` is the only way to send anything |
| `menta-ci dispatch --candidate ID --state S --public-key K` | dry run by default; `--really-dispatch --allow-remote` to send |
| `menta-ci reconcile --state S --work W --public-key K --allow-remote` | collect and verify results of dispatched candidates |
| `menta-ci verify-authorization FILE --public-key K` | check a record offline |
| `menta-ci render-package-workflow --orchestrator-sha SHA40` | the thin per-package workflow pinned to one orchestrator commit |

Policy lives in `policy/` (generic, versioned; the digest of the whole directory is part of every candidate identity): `targets.toml`, `backports.toml`,
`lintian.toml`, `purge-ignore.txt`, `autopkgtest/`, `vm/` (the desktop-specific session definition is a **fixture**, `vm/session-mate.toml`).
Per-package metadata lives in each package repo: `debian/menta-ci.toml`.
