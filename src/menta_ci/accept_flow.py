"""VERIFIED bundle -> build manifest -> whole-snapshot validation -> channel pointer (plan 8.1)."""
from __future__ import annotations

import hashlib
import shutil
import urllib.request
from pathlib import Path
from typing import Callable

from . import archive, repo_validation
from .artifacts_layer import ArtifactError, ArtifactStore, manifest_from_bundle
from .results import Result
from .targets import DEFAULT_POLICY, load_targets


def fetch_asset(pkg: dict, cache: Path) -> Path:
    """Local copy of a snapshot asset, digest-checked (a missing or altered asset is a hard failure: never 'probably fine')."""
    dest = cache / pkg["file"]
    if not dest.exists() or hashlib.sha256(dest.read_bytes()).hexdigest() != pkg["sha256"]:
        uri = pkg["uri"]
        if uri.startswith("file://"):
            shutil.copyfile(uri[7:], dest)
        elif uri.startswith("https://"):
            with urllib.request.urlopen(uri, timeout=120) as r:
                dest.write_bytes(r.read())
        else:
            raise ArtifactError(f"unsupported asset URI {uri!r}")
    if hashlib.sha256(dest.read_bytes()).hexdigest() != pkg["sha256"]:
        raise ArtifactError(f"{pkg['package']}: asset {pkg['uri']} differs from the recorded SHA-256")
    return dest


def snapshot_validator(cache: Path, policy_dir: Path = DEFAULT_POLICY, snapshot_provider=None, fetch: Callable = fetch_asset):
    """Repository-wide validation of one candidate snapshot: every asset present with its digest, and the *whole set* installable together."""
    cache.mkdir(parents=True, exist_ok=True)
    targets = load_targets(policy_dir)

    def validate(snap: dict) -> list[Result]:
        t = next(x for x in targets.values() if x.base == snap["base"] and not x.fallback_of)
        try:
            debs = [fetch(p, cache) for p in snap["packages"]]
        except (ArtifactError, OSError) as e:
            return [Result("REPO-004", "FAIL", t.name, f"snapshot asset unavailable or altered: {str(e)[:100]}", {"error": str(e)[:300]},
                           expected="every asset downloadable with its recorded SHA-256", actual=str(e)[:200], reproduction="menta-ci verify-snapshot")]
        arch = snap["packages"][0]["architecture"] if snap["packages"] else "amd64"
        snaps = (snapshot_provider or (lambda tt: archive.capture(tt, "amd64")))(t)
        return repo_validation.validate_set(debs, t, snaps, f"menta-ci accept {snap['snapshot_id']}", "amd64")
    return validate


def accept_verified_bundle(store: ArtifactStore, bundle: Path, body: dict, authorization_id: str, results: list[Result], uri_for: Callable[[Path], str],
                           validator, actor: str = "menta-ci") -> dict:
    manifest = manifest_from_bundle(bundle, body, authorization_id, results, uri_for)
    store.ingest_build(manifest)
    try:
        return store.accept(manifest["build_id"], validator, actor)
    except Exception:
        store.discard_unaccepted(manifest["build_id"])          # a refused build leaves no manifest behind
        raise
