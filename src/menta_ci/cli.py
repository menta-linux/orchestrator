from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import discovery
from .engine import validate
from .results import exit_code, verdict


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="menta-ci")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="enumerate pkg-* repos and report enrollment (read-only)")
    d.add_argument("--org")
    d.add_argument("--local", type=Path, help="directory of local pkg-* checkouts instead of the GitHub API")
    d.add_argument("--dry-run", action="store_true", default=True)

    pl = sub.add_parser("plan", help="discovery + upstream + dependency analysis for targets (read-only dry run)")
    pl.add_argument("--local", type=Path, required=True)
    pl.add_argument("--target", action="append", required=True)
    pl.add_argument("--offline", action="store_true", help="no network: skip uscan and the archive solver")
    pl.add_argument("--no-archive", action="store_true", help="skip the dose solver (still runs uscan)")
    pl.add_argument("--dry-run", action="store_true", default=True)

    c = sub.add_parser("candidate", help="run one candidate through the Phase-3 gates locally (never publishes or dispatches)")
    c.add_argument("--repo", type=Path, required=True, help="pkg-* checkout (git, clean debian/)")
    c.add_argument("--tarball", type=Path, required=True)
    c.add_argument("--sha256", required=True, help="authorized source sha256")
    c.add_argument("--upstream", required=True)
    c.add_argument("--target", required=True)
    c.add_argument("--workdir", type=Path, required=True)
    c.add_argument("--no-production", action="store_true")
    c.add_argument("--worktree", action="store_true", help="validate the uncommitted working tree of debian/ via a scratch snapshot (repo untouched)")

    k = sub.add_parser("keygen", help="create an Ed25519 authorization keypair (private key stays with the orchestrator)")
    k.add_argument("--out", type=Path, required=True)

    wk = sub.add_parser("weekly", help="central weekly run: discover, decide, preflight, authorize, (dispatch), reconcile")
    wk.add_argument("--local", type=Path, help="directory of pkg-* git checkouts; otherwise clone --org read-only")
    wk.add_argument("--org", default="menta-linux")
    wk.add_argument("--state", type=Path, required=True)
    wk.add_argument("--work", type=Path, required=True)
    wk.add_argument("--public-key", type=Path, required=True)
    wk.add_argument("--private-key", type=Path)
    wk.add_argument("--target", action="append", required=True)
    wk.add_argument("--only", action="append")
    wk.add_argument("--include-current", action="store_true")
    wk.add_argument("--dispatch", action="store_true", help="really dispatch (default: dry run that stops after authorization)")
    wk.add_argument("--allow-remote", action="store_true", help="permit calls to GitHub Actions (needs GH_TOKEN); never implied")

    rc = sub.add_parser("reconcile", help="collect and verify worker results for every dispatched candidate")
    rc.add_argument("--state", type=Path, required=True)
    rc.add_argument("--work", type=Path, required=True)
    rc.add_argument("--public-key", type=Path, required=True)
    rc.add_argument("--allow-remote", action="store_true")
    rc.add_argument("--candidate")
    rc.add_argument("--deliver-to", type=Path, help="checkout of the artifacts repository: deliver every VERIFIED build into its channel (needs GH_TOKEN with write access there)")
    rc.add_argument("--artifacts-repo", default="menta-linux/artifacts")
    rc.add_argument("--cache", type=Path, default=Path.home() / ".cache/menta-ci/assets")

    dp = sub.add_parser("dispatch", help="dispatch one AUTHORIZED candidate (dry run by default)")
    dp.add_argument("--candidate", required=True)
    dp.add_argument("--state", type=Path, required=True)
    dp.add_argument("--public-key", type=Path, required=True)
    dp.add_argument("--dry-run", action="store_true", default=True)
    dp.add_argument("--really-dispatch", action="store_true")
    dp.add_argument("--allow-remote", action="store_true")

    ch = sub.add_parser("channels", help="show the authoritative channel pointers and what is pending deployment")
    ch.add_argument("--artifacts", type=Path, required=True)
    pr = sub.add_parser("promote", help="promote an exact, previously tested staging snapshot to stable (dry run unless --confirm)")
    pr.add_argument("--artifacts", type=Path, required=True)
    pr.add_argument("--snapshot", required=True)
    pr.add_argument("--actor", required=True)
    pr.add_argument("--evidence", required=True)
    pr.add_argument("--channel", default="stable")
    pr.add_argument("--confirm", action="store_true", help="really move the pointer (otherwise a dry run is printed)")
    vs = sub.add_parser("verify-snapshot", help="verify a snapshot's integrity (ids, builds, identities, previous chain)")
    vs.add_argument("--artifacts", type=Path, required=True)
    vs.add_argument("--snapshot", required=True)

    ac = sub.add_parser("accept", help="merge a committed build manifest into its channel after validating the whole candidate snapshot")
    ac.add_argument("--artifacts", type=Path, required=True)
    ac.add_argument("--build", required=True)
    ac.add_argument("--cache", type=Path, required=True)
    ac.add_argument("--actor", default="menta-ci")
    at = sub.add_parser("attention", help="print the markdown list of candidates that need a human (empty output = nothing to do)")
    at.add_argument("--state", type=Path, required=True)
    at.add_argument("--report", type=Path, help="weekly report.json (unresolvable upstreams are listed too)")
    sp = sub.add_parser("status-page", help="render the static package-status table (Menta channels vs Debian vs upstream)")
    sp.add_argument("--artifacts", type=Path, required=True)
    sp.add_argument("--repos", type=Path, required=True, help="directory of pkg-* checkouts (read for their debian/watch)")
    sp.add_argument("--out", type=Path, required=True)
    pb = sub.add_parser("publish", help="render, sign, verify and atomically deploy the APT site from channels.json")
    pb.add_argument("--artifacts", type=Path, required=True)
    pb.add_argument("--out", type=Path, required=True)
    pb.add_argument("--cache", type=Path, required=True)
    pb.add_argument("--key-env", default="APT_GPG_PRIVATE_KEY", help="environment variable holding the armored private key (never a file argument, never logged)")
    pb.add_argument("--deployed-url", help="URL of the live site's generation.json: publish only when the desired generation is newer")

    va = sub.add_parser("verify-authorization", help="verify a signed authorization record")
    va.add_argument("record", type=Path)
    va.add_argument("--public-key", type=Path, required=True)

    rw = sub.add_parser("render-package-workflow", help="render the thin package workflow pinned to an orchestrator commit")
    rw.add_argument("--orchestrator-sha", required=True)
    rw.add_argument("--out", type=Path)

    v = sub.add_parser("validate", help="structural validation of one candidate")
    v.add_argument("--packaging", type=Path, required=True, help="the candidate's debian/ directory")
    v.add_argument("--staging", type=Path, required=True, help="pre-split upstream install tree (DESTDIR)")
    v.add_argument("--target", required=True)

    a = ap.parse_args(argv)
    if a.cmd == "discover":
        if bool(a.org) == bool(a.local):
            ap.error("give exactly one of --org / --local")
        repos = discovery.local_repos(a.local) if a.local else discovery.github_repos(a.org)
        out = [vars(discovery.check(r)) for r in repos]
        json.dump(out, sys.stdout, indent=2, sort_keys=True)
        print()
        return 0
    if a.cmd in ("channels", "promote", "verify-snapshot"):
        from .artifacts_layer import ArtifactError, ArtifactStore
        store = ArtifactStore(a.artifacts)
        try:
            if a.cmd == "channels":
                out = {"channels": store.channels(), "state": store.state()}
            elif a.cmd == "verify-snapshot":
                out = {"snapshot": a.snapshot, "problems": store.verify_snapshot(a.snapshot)}
                print(json.dumps(out, indent=1))
                return 1 if out["problems"] else 0
            else:
                out = store.promote(a.snapshot, a.actor, a.evidence, a.channel, dry_run=not a.confirm)
        except ArtifactError as e:
            print(f"refused: {e}", file=sys.stderr)
            return 1
        print(json.dumps(out, indent=1, sort_keys=True))
        return 0
    if a.cmd in ("accept", "publish"):
        import datetime as dt, os
        from . import accept_flow, apt_publisher
        from .artifacts_layer import ArtifactError, ArtifactStore
        store = ArtifactStore(a.artifacts)
        try:
            if a.cmd == "accept":
                r = store.accept(a.build, accept_flow.snapshot_validator(a.cache), a.actor)
                print(json.dumps(r, indent=1))
                return 0
            if a.deployed_url:
                import urllib.request
                try:
                    live = json.load(urllib.request.urlopen(a.deployed_url, timeout=30))
                except Exception:                       # nothing deployed yet (first publication) or unreachable: treat as generation -1
                    live = {"generation": -1, "channels": {}}
                (a.artifacts / "deployed.json").write_text(json.dumps(live))
                if store.state()["pending"] is False and live["generation"] == store.channels()["generation"]:
                    print(json.dumps({"published": False, "reason": "live site already at the desired generation"}))
                    return 0
            signer = apt_publisher.Signer(os.environ.get(a.key_env), apt_publisher.load_policy()["fingerprint"])
            try:
                r = apt_publisher.publish(store, signer, a.out, dt.datetime.now(dt.timezone.utc), cache=a.cache)
            finally:
                signer.close()
            print(json.dumps({"published": True, "generation": r.generation, "site": str(r.site)}))
            return 0
        except (ArtifactError, apt_publisher.PublishError) as e:
            print(f"refused: {e}", file=sys.stderr)
            return 1
    if a.cmd == "keygen":
        from . import authorization as au
        priv, pub = au.generate_keypair()
        pp, pu = au.write_keypair(priv, a.out)
        print(json.dumps({"private_key": str(pp), "public_key": str(pu), "key_id": au.key_id(pub)}))
        return 0
    if a.cmd == "verify-authorization":
        import datetime as dt
        from . import authorization as au
        try:
            body = au.verify(json.loads(a.record.read_text()), au.load_public(a.public_key), dt.datetime.now(dt.timezone.utc))
        except au.AuthorizationError as e:
            print(f"INVALID {e}", file=sys.stderr)
            return 1
        print(json.dumps({"valid": True, "candidate_id": body["candidate_id"], "repository": body["repository"], "expires_at": body["expires_at"]}))
        return 0
    if a.cmd == "attention":
        from . import attention
        from .store import Store
        problems, current = [], None
        if a.report and a.report.exists():
            try:
                current = {e["candidate_id"] for e in json.loads(a.report.read_text()).get("entries", []) if e.get("candidate_id")}
                problems = [(e["repo"], e["reason"]) for e in json.loads(a.report.read_text()).get("entries", [])
                            if e.get("repo") and not e.get("candidate_id") and e.get("state") in ("REVIEW", "FAIL", "INFRA_ERROR") and e.get("reason")]
            except (ValueError, KeyError):
                pass
        print(attention.render(attention.collect(Store(a.state / "state"), current), problems), end="")
        return 0
    if a.cmd == "status-page":
        from . import archive, status_page
        from .plan import resolve_upstream
        from .targets import load_targets
        T = load_targets()
        deb = lambda tgt, suite: (lambda srcs: status_page.debian_versions(archive.capture(T[tgt], suites=(suite,)), suite, srcs))
        def up(d):
            u = resolve_upstream(d)
            return u.latest if u.state in ("newer", "up-to-date", "older") and u.latest else None
        print(json.dumps(status_page.build_site(a.artifacts, a.repos, a.out, deb("trixie-native", "trixie"), deb("sid", "unstable"), up)))
        return 0
    if a.cmd == "render-package-workflow":
        import re
        if not re.fullmatch(r"[0-9a-f]{40}", a.orchestrator_sha):
            print("--orchestrator-sha must be a full 40-hex commit (workflows are pinned, never to a branch or tag)", file=sys.stderr)
            return 2
        text = (Path(__file__).resolve().parents[2] / "templates" / "pkg-build.yml").read_text().replace("__ORCHESTRATOR_SHA__", a.orchestrator_sha)
        (a.out.write_text(text) if a.out else print(text, end=""))
        return 0
    if a.cmd in ("weekly", "reconcile", "dispatch"):
        return _orchestrate(a)
    if a.cmd == "candidate":
        from .pipeline import run_candidate
        repo = a.repo
        if a.worktree:
            from .source import worktree_snapshot
            repo = worktree_snapshot(a.repo, a.workdir / "worktree-snapshot" / a.repo.name)
        run = run_candidate(repo, a.tarball, a.sha256, a.upstream, a.target, a.workdir, production=not a.no_production)
        json.dump(run.to_dict(), sys.stdout, indent=2, sort_keys=True, default=str)
        print()
        print(f"STATE {run.state}", file=sys.stderr)
        return 0 if run.state == "BUILT" else 1
    if a.cmd == "plan":
        from .plan import plan
        rep = plan(a.local, a.target, offline=a.offline, with_archive=not a.no_archive)
        json.dump(rep, sys.stdout, indent=2, sort_keys=True)
        print()
        return 0
    results = validate(a.packaging, a.staging, a.target)
    json.dump([r.to_dict() for r in results], sys.stdout, indent=2, sort_keys=True)
    print()
    v = verdict(results)
    print(f"VERDICT {v}", file=sys.stderr)
    return exit_code(v)




def _transport(a):
    import os
    from .transport import GitHubTransport, TransportError
    try:
        return GitHubTransport(os.environ.get("GH_TOKEN", ""), allow_remote=a.allow_remote)
    except TransportError as e:
        print(f"refused: {e}", file=sys.stderr)
        raise SystemExit(2)


def _orchestrate(a) -> int:
    import datetime as dt
    from . import authorization as au
    from .dispatch import DispatchRefused, dispatch
    from .final_gate import default_final_gate
    from .reconcile import reconcile_all, reconcile_candidate
    from .store import Store
    from .weekly import WeeklyConfig, run_weekly
    if a.cmd == "weekly":
        import os
        from . import discovery, mirror
        local = a.local
        if not local:                                          # read-only: list and clone the organization's pkg-* repositories at pinned heads
            token = os.environ.get("GH_TOKEN")
            if not a.allow_remote:
                print("refused: discovering the organization needs network access to GitHub: pass --allow-remote (explicit authorization)", file=sys.stderr)
                return 2
            local = a.work / "repos"
            discovery.clone_repos(discovery.list_org_repos(a.org, token=token), local, token)
        transport = _transport(a) if (a.dispatch or a.allow_remote) else None
        cfg = WeeklyConfig(repos_dir=local, state_dir=a.state, work_dir=a.work, public_key=a.public_key, targets=a.target, private_key=a.private_key,
                           transport=transport, org=a.org, dispatch_enabled=a.dispatch, only=a.only, include_current=a.include_current,
                           mirror=(mirror.gh_mirror(os.environ["MENTA_CI_SOURCE_MIRROR"]) if a.dispatch and os.environ.get("MENTA_CI_SOURCE_MIRROR") else None),
                           publish_authorization=(mirror.gh_publish_authorization(os.environ["MENTA_CI_SOURCE_MIRROR"]) if a.dispatch and os.environ.get("MENTA_CI_SOURCE_MIRROR") else None))
        json.dump(run_weekly(cfg).to_dict(), sys.stdout, indent=1, sort_keys=True, default=str)
        print()
        return 0
    pub = au.load_public(a.public_key)
    store, auths = Store(a.state / "state"), au.AuthorizationStore(a.state / "authorizations")
    now = dt.datetime.now(dt.timezone.utc)
    if a.cmd == "dispatch":
        really = a.really_dispatch
        tr = _transport(a) if really else None
        try:
            entry = dispatch(store, auths, tr, a.candidate, pub, now, dry_run=not really)
        except DispatchRefused as e:
            print(f"refused: {e}", file=sys.stderr)
            return 1
        print(json.dumps(entry, indent=1, sort_keys=True))
        return 0
    tr = _transport(a)
    gate = lambda b, body, rec: default_final_gate(b, body, rec)
    outs = ({a.candidate: reconcile_candidate(store, auths, tr, a.candidate, pub, a.work / "fetched", gate, now)} if a.candidate
            else reconcile_all(store, auths, tr, pub, a.work / "fetched", gate, now))
    report = {c: {"state": o.state, "reason": o.reason} for c, o in outs.items()}
    if a.deliver_to:
        from . import accept_flow, deliver as dl
        from .artifacts_layer import ArtifactStore
        from .reconcile import artifact_name

        def fetch_bundle(rec, body):
            repo = body["repository"]
            run_id = rec["evidence"]["run_id"]
            art = next(x for x in tr.list_artifacts(repo, run_id) if x.name == artifact_name(rec["candidate_id"]))
            return tr.download_artifact(repo, art, a.work / "redelivery" / rec["candidate_id"][7:23])
        delivered = dl.deliver(store, auths, ArtifactStore(a.deliver_to), a.artifacts_repo, dl.gh_publish_assets(a.artifacts_repo),
                               accept_flow.snapshot_validator(a.cache), pub, lambda cid: outs[cid].results if cid in outs else [], fetch_bundle=fetch_bundle)
        for c, v in delivered.items():
            report.setdefault(c, {})["delivery"] = v
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
