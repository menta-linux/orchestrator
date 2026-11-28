# Running in production (what actually happens, and what to do when it doesn't)

## The cycle (all on GitHub, no human)
1. **weekly** (`weekly.yml`, every day 09:17 UTC — idempotent, a quiet day does nothing — or by hand): finds new upstream versions per package (`debian/menta-ci.toml`: `release_policy = "releases" | "snapshot"`, the
   uscan watch is generated), runs the preflight builds and gates, signs an authorization, publishes it as an asset of the `authorizations` release and the exact source
   tarball as `src-<sha16>`, dispatches each package's `build.yml`. After 25 minutes it starts **reconcile**.
2. **worker** (`pkg-*/.github/workflows/build.yml` -> `build-worker.yml` at the pinned orchestrator commit): fetches and verifies its authorization, builds in a chroot, uploads
   the bundle as an artifact. It never publishes.
3. **reconcile** (`reconcile.yml`, also every 30 minutes as a backstop): downloads and verifies each bundle (final gates), then delivers: `.deb` files to a `build-<id>`
   release of `artifacts`, an immutable manifest, `accept` into `staging` (trixie) or `unstable` (sid), commit to `artifacts`.
4. **apt publish** (`apt` repo, `publish.yml`, every 30 minutes or by hand): renders, signs and deploys the site from `artifacts/channels.json`.
5. **stable** is never automatic: approve the `stable-promotion` environment on `artifacts` (`promote.yml`).

Everything that needs a person is in the single issue **"Menta CI: attention needed"** in this repository; it closes itself when nothing is left.

## Switches
- `MENTA_CI_PRODUCTION` (variable): `true` = the weekly run really dispatches; `false` = rehearsal (authorizes, builds nothing).
- `MENTA_CI_DELIVER` (variable): `true` = reconcile delivers into `artifacts` (needs the GitHub App with Contents: write on `artifacts`).
- Per package: `release_policy` in `debian/menta-ci.toml` (and `snapshot_base` for snapshots, `upstream_url` when the Homepage is not the GitHub project).

## Things that will bite you
- **Pins.** Each `pkg-*/build.yml` pins a full orchestrator commit. A change under `policy/` (or to `build-worker.yml`) needs `render-package-workflow` + a re-pin of every
  package repository: the worker checks the policy digest of *its* commit against the authorization. A change that only affects the orchestrator side does not.
- **Retries.** A candidate that fails for a transient reason (infrastructure, a worker refusal, `BLD-002` after the build, a failed delivery) is retried up to three times;
  after that the issue says "needs a maintainer". A deterministic failure (a patch that no longer applies, an ownership problem) waits for a packaging change.
- **Schedules** on GitHub are best effort; the weekly run starts reconcile itself, and every step can be started by hand (`gh workflow run ...`).
- **State** between runs is the `orchestrator-state` artifact of the newest successful weekly or reconcile run (`scripts/restore-state.sh`); both workflows share one
  concurrency group so they never overwrite each other.
- Actions expression language has no substring function and `vars.*` inside a reusable workflow is the *caller's*: the public key and authorization URL come from the pinned commit.
