"""The standardized package worker (plan 7): an executor, not a release manager.

It builds exactly what an authorization binds — nothing it discovers itself — and writes an immutable bundle plus a result record
the orchestrator verifies independently. Exit codes: 0 built, 1 build failed (bundle still written), 2 refused (nothing built).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

from . import __version__, archive, authorization as au, menta_channel
from .build import build_chain
from .candidate import sha256_file, target_policy_digest
from .source import SourceError, packaging_commit, prepare
from .targets import DEFAULT_POLICY, load_targets

REFUSED, FAILED, OK = 2, 1, 0


def _refuse(out: Path, code: str, msg: str) -> int:
    out.mkdir(parents=True, exist_ok=True)
    (out / "worker-result.json").write_text(json.dumps({"schema_version": 1, "status": "REFUSED", "refusal": code, "detail": msg, "worker": f"menta-ci {__version__}"}, indent=1))
    print(f"REFUSED {code}: {msg}", file=sys.stderr)
    return REFUSED


def _checkout_head(checkout: Path) -> str:
    """Explicit commit of the checked-out tree; the dispatch ref is *not* trusted as a substitute (plan 7)."""
    return packaging_commit(checkout)


def run(authorization: Path, public_key: Path, checkout: Path, repository: str, workflow: str, out: Path, workdir: Path,
        policy_dir: Path = DEFAULT_POLICY, source_file: Path | None = None, pool_dir: Path | None = None, now: dt.datetime | None = None,
        arch: str = "amd64") -> int:
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        record = json.loads(authorization.read_text())
        commit = _checkout_head(checkout)
        # which policy applies follows the candidate's base; reading it before verification is safe: the signature covers base and digest alike
        claimed = str(record.get("body", {}).get("candidate", {}).get("target", ""))
        base = claimed if claimed.isalpha() else ""
        body = au.verify(record, au.load_public(public_key), now, au.Expectation(
            repository=repository, workflow=workflow, packaging_commit=commit, policy_digest=target_policy_digest(policy_dir, base), architecture=arch))
    except au.AuthorizationError as e:
        return _refuse(out, e.code, str(e))
    except (OSError, ValueError, SourceError) as e:
        return _refuse(out, "INPUT", f"{type(e).__name__}: {e}")

    cand, src = body["candidate"], body["source"]
    targets = load_targets(policy_dir)
    if body["build_environment"] not in targets:
        return _refuse(out, "TARGET", f"unknown build environment {body['build_environment']!r}")
    env = targets[body["build_environment"]]

    # --- source: the authorized bytes, from the authorized URL (or a pre-staged file in isolated tests), digest-checked
    workdir.mkdir(parents=True, exist_ok=True)
    tarball = workdir / src["filename"]
    try:
        if source_file is not None:
            shutil.copyfile(source_file, tarball)
        else:
            with urllib.request.urlopen(urllib.request.Request(src["url"], headers={"User-Agent": "menta-ci-worker"}), timeout=300) as r:
                tarball.write_bytes(r.read())
    except OSError as e:
        return _refuse(out, "SOURCE-FETCH", str(e))
    if sha256_file(tarball) != src["sha256"]:
        return _refuse(out, "SOURCE-DIGEST", f"downloaded source {sha256_file(tarball)} != authorized {src['sha256']}")

    # --- verified prerequisite builds: exact digests or nothing
    pool: list[Path] = []
    for item in body["dependency_snapshot"]["pool"]:
        f = (pool_dir / f"{item['package']}_{item['version']}.deb") if pool_dir else None
        cands = sorted(pool_dir.glob(f"{item['package']}_*.deb")) if pool_dir else []
        match = [c for c in cands if sha256_file(c) == item["sha256"]]
        if not match:
            return _refuse(out, "POOL-DIGEST", f"prerequisite {item['package']} {item['version']} missing or digest differs")
        pool.append(match[0])

    # --- prepare exactly the authorized candidate and require the same version the orchestrator computed
    try:
        prep = prepare(checkout, tarball, src["sha256"], cand["upstream_version"], env, workdir / "src", commit=commit,
                       accepted=(), all_suffixes=tuple(t.version_suffix for t in targets.values()))
    except SourceError as e:
        return _refuse(out, "SOURCE", str(e))
    if prep.dsc is None or prep.version != body["version"]:
        return _refuse(out, "VERSION", f"prepared version {prep.version} != authorized {body['version']} (or a patch no longer applies)")

    menta_repo = None
    bound = body["dependency_snapshot"].get("menta_channel")
    if bound:
        # the authorization bound Menta's published channel as a dependency source: refuse if it has moved or cannot be verified
        try:
            menta_repo = menta_channel.repo_for(bound["channel"], policy_dir)
            now_pub = menta_channel.published(menta_repo, arch)
        except (menta_channel.ChannelError, archive.ArchiveError, OSError) as e:
            return _refuse(out, "CHANNEL", f"Menta channel {bound['channel']} unavailable or unverifiable: {str(e)[:150]}")
        if now_pub.packages_sha256 != bound["packages_sha256"]:
            return _refuse(out, "CHANNEL-MOVED", f"Menta channel {bound['channel']} changed since authorization (index {now_pub.packages_sha256[:12]} != {bound['packages_sha256'][:12]}): re-authorize")
    outcome = build_chain(prep.dsc, [env], workdir / "build", arch, extra_packages=tuple(pool), menta_repo=menta_repo)
    att = outcome.used or outcome.attempts[-1]
    out.mkdir(parents=True, exist_ok=True)
    files = []
    if outcome.state == "BUILT":
        for f in sorted([*att.outdir.glob("*.deb"), *att.outdir.glob("*.changes"), *att.outdir.glob("*.buildinfo"), prep.dsc,
                         *prep.dsc.parent.glob("*.orig.*"), *prep.dsc.parent.glob("*.debian.tar.*"), *prep.dsc.parent.glob("*.tar.*")]):
            if f.is_file() and not (out / f.name).exists():
                shutil.copy2(f, out / f.name)
    for log in (att.log,):
        if log:
            shutil.copy2(log, out / "build.log")
    for f in sorted(out.iterdir()):
        files.append({"name": f.name, "size": f.stat().st_size, "sha256": sha256_file(f)})
    result = {"schema_version": 1, "status": outcome.state, "candidate_id": body["candidate_id"], "authorization_id": record["authorization_id"],
              "repository": repository, "workflow": workflow, "packaging_commit": commit, "source_sha256": src["sha256"],
              "build_environment": body["build_environment"], "version": prep.version, "files": [f for f in files if f["name"] != "worker-result.json"],
              "attempts": [a.to_dict() for a in outcome.attempts], "worker": f"menta-ci {__version__}",
              "finished_at": dt.datetime.now(dt.timezone.utc).strftime(au.FMT)}
    (out / "worker-result.json").write_text(json.dumps(result, indent=1, sort_keys=True))
    return OK if outcome.state == "BUILT" else FAILED


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="menta-ci-worker")
    ap.add_argument("--authorization", type=Path, required=True)
    ap.add_argument("--public-key", type=Path, required=True)
    ap.add_argument("--checkout", type=Path, required=True)
    ap.add_argument("--repository", required=True)
    ap.add_argument("--workflow", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--workdir", type=Path, required=True)
    ap.add_argument("--policy-dir", type=Path, default=DEFAULT_POLICY)
    ap.add_argument("--source-file", type=Path)
    ap.add_argument("--pool-dir", type=Path)
    a = ap.parse_args(argv)
    return run(a.authorization, a.public_key, a.checkout, a.repository, a.workflow, a.out, a.workdir, a.policy_dir, a.source_file, a.pool_dir)


if __name__ == "__main__":
    raise SystemExit(main())
