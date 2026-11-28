"""Delivery: a VERIFIED worker bundle becomes published content. Assets go to a release of the artifacts repository, the immutable build manifest
is recorded, and the build is accepted into the channel its target feeds (validated as a whole set). The APT site follows by itself
(the publisher converges to channels.json). Any refusal leaves the candidate in REVIEW with the reason: it is never silently dropped."""
from __future__ import annotations

import datetime as dt
import os
import subprocess
from pathlib import Path
from typing import Callable

from . import authorization as au
from .accept_flow import accept_verified_bundle
from .artifacts_layer import ArtifactError, ArtifactStore
from .store import Store


def github_asset_name(name: str) -> str:
    """GitHub rewrites characters it dislikes in uploaded asset names (a `~` becomes `.`): the recorded URL must use the name it will actually serve."""
    import re
    return re.sub(r"[^A-Za-z0-9_.+-]", ".", name)


def release_tag(candidate_id: str) -> str:
    return "build-" + candidate_id.split(":")[1][:16]


def gh_publish_assets(repo: str, runner=subprocess.run) -> Callable[[str, list[Path]], None]:
    """Create (or complete) the release `tag` of `repo` with exactly these files, using the gh CLI and GH_TOKEN from the environment."""
    def publish(tag: str, files: list[Path]) -> None:
        env = {**os.environ, "GH_TOKEN": os.environ.get("MENTA_CI_DELIVER_TOKEN", os.environ.get("GH_TOKEN", ""))}   # write access to artifacts only
        have = runner(["gh", "release", "view", tag, "-R", repo], capture_output=True, text=True, env=env)
        if have.returncode != 0:
            p = runner(["gh", "release", "create", tag, "-R", repo, "--title", tag, "--notes", "Packages of one verified build.", *map(str, files)],
                       capture_output=True, text=True, env=env)
        else:
            p = runner(["gh", "release", "upload", tag, "-R", repo, "--clobber", *map(str, files)], capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise ArtifactError(f"release {tag}: {p.stderr.strip()[-200:]}")
    return publish


def deliver(store: Store, auths: au.AuthorizationStore, artifacts: ArtifactStore, repo: str, publish_assets: Callable[[str, list[Path]], None],
            validator, public_key, results_for: Callable[[str], list], actor: str = "menta-ci",
            asset_uri: Callable[[str, Path], str] | None = None, fetch_bundle: Callable[[dict, dict], Path] | None = None) -> dict[str, str]:
    """Deliver every VERIFIED candidate; returns {candidate_id: PUBLISHED | REVIEW: reason}. Each one is isolated from the others."""
    out: dict[str, str] = {}
    for rec in store.all():
        if rec["state"] != "VERIFIED":
            continue
        cid = rec["candidate_id"]
        try:
            record = auths.get(rec["authorization_id"])
            body = au.verify(record, public_key, dt.datetime.strptime(record["body"]["issued_at"], au.FMT).replace(tzinfo=dt.timezone.utc))
            bundle = Path(rec["evidence"]["bundle_dir"])
            if not any(bundle.glob("*.deb")):
                # verification and delivery usually run on different machines: the bundle's recorded path is gone, so fetch the very same artifact again
                # and insist on the digest recorded when it was verified
                if fetch_bundle is None:
                    raise ArtifactError(f"bundle {bundle} is no longer available")
                bundle = fetch_bundle(rec, body)
                from .reconcile import bundle_digest
                want = rec["evidence"].get("bundle_digest")
                if want and bundle_digest(bundle) != want:
                    raise ArtifactError("the re-downloaded bundle differs from the one that was verified")
            tag = release_tag(cid)
            debs = [p for p in sorted(bundle.glob("*.deb")) if not p.name.split("_")[0].endswith("-dbgsym")]
            if not debs:
                raise ArtifactError("the bundle contains no packages")
            publish_assets(tag, debs)
            uri = (lambda p: asset_uri(tag, p)) if asset_uri else (lambda p: f"https://github.com/{repo}/releases/download/{tag}/{github_asset_name(p.name)}")
            accept_verified_bundle(artifacts, bundle, body, rec["authorization_id"], results_for(cid), uri, validator, actor)
            store.transition(cid, "PUBLISHED", f"accepted into its channel ({tag})", expect="VERIFIED")
            out[cid] = "PUBLISHED"
        except Exception as e:                                   # noqa: BLE001 - one bad candidate must not stop the others
            reason = f"{type(e).__name__}: {str(e)[:200]}"
            if "would downgrade" in str(e) or "never published twice" in str(e):
                # a newer version of this package is already published, or this very version already is (rebuilt, bytes differ): this candidate is obsolete
                # or a duplicate, which is not an error to retry and not something for a human
                try:
                    store.transition(cid, "SUPERSEDED", f"not delivered: {str(e)[:200]}", expect="VERIFIED")
                except Exception:                                # noqa: BLE001
                    pass
                out[cid] = f"SUPERSEDED: {str(e)[:120]}"
                continue
            attempts = int(rec.get("evidence", {}).get("delivery_attempts", 0)) + 1
            try:
                if attempts < 3:                                 # delivery is retried in place (the verified build is still good); only then is a human told
                    store.update(cid, evidence={**rec.get("evidence", {}), "delivery_attempts": attempts, "delivery_error": reason})
                    out[cid] = f"RETRY {attempts}/3: {reason}"
                    continue
                store.transition(cid, "REVIEW", f"delivery refused: {reason}", expect="VERIFIED")
            except Exception:                                    # noqa: BLE001
                pass
            out[cid] = f"REVIEW: {reason}"
    return out
