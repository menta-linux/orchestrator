"""Immutable builds, complete snapshots, authoritative channels (plan 8). Local file layout == the `artifacts` repository's tree.

builds/<id>.json      immutable build manifests (write-once)          snapshots/<id>.json   immutable complete package sets (content-addressed)
channels.json         the ONLY mutable pointer file, with a generation  history.jsonl        append-only audit trail of every pointer move
deployed.json         what the publisher has actually deployed (desired != deployed is visible)
Binary files are referenced by URI + SHA-256, never stored here.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Callable

import jsonschema

from .candidate import canonical
from .debian import compare_versions
from .results import Result, load_schema

CHANNELS = ("stable", "staging", "unstable", "resolute")
OPTIONAL_CHANNELS = ("resolute",)          # absent from channels.json until they hold something: older tools reject unknown channels
ROUTE = {"trixie": "staging", "sid": "unstable", "resolute": "resolute"}            # a build advances exactly one channel; `stable` is never automatic
BASE_OF = {"stable": "trixie", "staging": "trixie", "unstable": "sid", "resolute": "resolute"}
Validator = Callable[[dict], list[Result]]


class ArtifactError(Exception):
    pass


class Conflict(ArtifactError):
    """The channel moved while we worked (compare-and-swap lost)."""


def _schema(name: str) -> dict:
    s = load_schema("artifacts.schema.json")
    return {"$schema": s["$schema"], "$defs": s["$defs"], "$ref": f"#/$defs/{name}"}


def snapshot_id(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "snapshot_id"}
    return "s-" + hashlib.sha256(canonical(body)).hexdigest()[:16]


def _write_once(path: Path, doc: dict) -> bool:
    data = json.dumps(doc, indent=1, sort_keys=True).encode()
    if path.exists():
        if path.read_bytes() != data:
            raise ArtifactError(f"{path.name}: refusing to overwrite an immutable document with different content")
        return False
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    path.chmod(0o444)
    return True


def merge(base: dict | None, build: dict, retain: frozenset[str] = frozenset()) -> dict:
    """Candidate snapshot = the current channel content with ONE source replaced. Unrelated sources are preserved untouched; every
    binary the old build of this source provided is removed unless deliberately retained (transitions); nothing is silently orphaned."""
    src = build["source_package"]
    pkgs = [] if base is None else list(base["packages"])
    old = [p for p in pkgs if p["source"] == src]
    kept = [p for p in pkgs if p["source"] != src or p["package"] in retain]
    new = build["packages"]
    taken = {(p["package"], p["architecture"]): p for p in kept}
    for p in new:
        key = (p["package"], p["architecture"])
        if key in taken:
            other = taken[key]
            if other["source"] != src:
                raise ArtifactError(f"binary {p['package']}:{p['architecture']} is already provided by source {other['source']}: rename/ownership change needs a deliberate transition")
            if p["package"] in retain:
                raise ArtifactError(f"{p['package']} is both retained and rebuilt")
        taken[key] = p
    for old_p in old:                                                   # monotonic: never go backwards, never reuse a version for different bytes
        for p in new:
            if p["package"] == old_p["package"] and p["architecture"] == old_p["architecture"]:
                if p["version"] == old_p["version"] and p["sha256"] != old_p["sha256"]:
                    raise ArtifactError(f"{p['package']} {p['version']}: different bytes under an existing version (never published twice)")
                if not compare_versions(p["version"], "ge", old_p["version"]):
                    raise ArtifactError(f"{p['package']}: {p['version']} would downgrade {old_p['version']}")
    final = sorted(taken.values(), key=lambda p: (p["package"], p["architecture"]))
    sources = {s: dict(v) for s, v in (base or {"sources": {}})["sources"].items() if s != src or any(p["source"] == src for p in kept)}
    sources[src] = {"version": build["version"], "build_id": build["build_id"]}
    doc = {"schema_version": 1, "snapshot_id": "s-0000000000000000", "base": build["target"], "previous": base["snapshot_id"] if base else None,
           "packages": final, "sources": dict(sorted(sources.items())), "builds": sorted({p["build_id"] for p in final}), "validation": []}
    return doc


class ArtifactStore:
    def __init__(self, root: Path, clock=None):
        self.root, self.clock = root, clock
        for d in ("builds", "snapshots", "reports"):
            (root / d).mkdir(parents=True, exist_ok=True)
        if not (root / "channels.json").exists():
            self._write_channels({"schema_version": 1, "generation": 0,
                                  "channels": {c: {"base": BASE_OF[c], "snapshot": None} for c in CHANNELS}})

    # ------------------------------------------------------------ plumbing
    @contextmanager
    def _lock(self):
        with open(self.root / ".lock", "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def channels(self) -> dict:
        doc = json.loads((self.root / "channels.json").read_text())
        for c in OPTIONAL_CHANNELS:
            doc["channels"].setdefault(c, {"base": BASE_OF[c], "snapshot": None})
        return doc

    def _write_channels(self, doc: dict) -> None:
        doc = {**doc, "channels": {c: v for c, v in doc["channels"].items() if c not in OPTIONAL_CHANNELS or v["snapshot"]}}
        jsonschema.validate(doc, _schema("channels"))
        tmp = self.root / "channels.json.tmp"
        tmp.write_text(json.dumps(doc, indent=1, sort_keys=True))
        os.replace(tmp, self.root / "channels.json")

    def _history(self, entry: dict) -> None:
        import datetime as dt
        entry["at"] = (self.clock() if self.clock else dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(self.root / "history.jsonl", "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")

    def history(self) -> list[dict]:
        p = self.root / "history.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def snapshot(self, sid: str | None) -> dict | None:
        if sid is None or not (self.root / "snapshots" / f"{sid}.json").exists():
            return None
        return json.loads((self.root / "snapshots" / f"{sid}.json").read_text())

    def build(self, build_id: str) -> dict:
        return json.loads((self.root / "builds" / f"{build_id.split(':')[-1]}.json").read_text())

    # ------------------------------------------------------------ builds
    def ingest_build(self, manifest: dict) -> dict:
        jsonschema.validate(manifest, _schema("build"))
        for p in manifest["packages"]:
            if p["build_id"] != manifest["build_id"] or p["source"] != manifest["source_package"]:
                raise ArtifactError(f"{p['package']}: package record does not belong to build {manifest['build_id'][:19]}")
        path = self.root / "builds" / f"{manifest['build_id'].split(':')[-1]}.json"
        if path.exists() and not self._referenced(manifest["build_id"]):
            # a manifest nobody accepted (an earlier attempt failed validation) was never published: it may be replaced. Accepted ones stay immutable.
            strip = lambda m: {**m, "packages": [{k: v for k, v in p.items() if k != "uri"} for p in m["packages"]]}
            old = json.loads(path.read_text())
            if strip(old) == strip(manifest) and old != manifest:        # only where the files can be downloaded differs: never the content or identity
                path.chmod(0o644)
                path.unlink()
        _write_once(path, manifest)
        return manifest

    def _referenced(self, build_id: str) -> bool:
        for f in (self.root / "snapshots").glob("*.json"):
            if any(p.get("build_id") == build_id for p in json.loads(f.read_text()).get("packages", [])):
                return True
        return False

    def discard_unaccepted(self, build_id: str) -> None:
        """Remove the manifest of a build that was not accepted (a failed attempt must leave nothing behind)."""
        path = self.root / "builds" / f"{build_id.split(':')[-1]}.json"
        if path.exists() and not self._referenced(build_id):
            path.chmod(0o644)
            path.unlink()

    # ------------------------------------------------------------ automatic acceptance
    def accept(self, build_id: str, validator: Validator, actor: str = "menta-ci", retain: frozenset[str] = frozenset(), retries: int = 5) -> dict:
        """Merge a verified build into the channel its target feeds, re-validate the *exact* candidate snapshot, then move the pointer with
        compare-and-swap. If the channel moved meanwhile the merge is redone on the new content and revalidated; never a blind overwrite."""
        build = self.build(build_id)
        channel = ROUTE[build["target"]]
        for _ in range(retries):
            seen = self.channels()
            base = self.snapshot(seen["channels"][channel]["snapshot"])
            if base is not None and base["sources"].get(build["source_package"], {}).get("build_id") == build["build_id"]:
                return {"channel": channel, "snapshot": base["snapshot_id"], "generation": seen["generation"], "changed": False}   # already accepted: idempotent
            cand = merge(base, build, retain)
            results = validator(cand)                                   # repository-wide validation of THIS candidate, outside the lock
            bad = [r for r in results if r.status in ("FAIL", "REVIEW", "INFRA_ERROR")]
            if bad:
                raise ArtifactError(f"candidate snapshot rejected: {bad[0].rule_id} {bad[0].status} {bad[0].summary[:100]}")
            cand["validation"] = [{"rule": r.rule_id, "status": r.status, "summary": r.summary[:120]} for r in results]
            cand["snapshot_id"] = snapshot_id(cand)
            jsonschema.validate(cand, _schema("snapshot"))
            with self._lock():
                now = self.channels()
                if now["generation"] != seen["generation"]:
                    if now["channels"][channel]["snapshot"] == seen["channels"][channel]["snapshot"]:
                        pass                                            # a different channel moved: ours is still based on the current content
                    else:
                        continue                                        # our channel moved: rebase and revalidate
                if now["channels"][channel]["snapshot"] == cand["snapshot_id"]:
                    return {"channel": channel, "snapshot": cand["snapshot_id"], "generation": now["generation"], "changed": False}
                _write_once(self.root / "snapshots" / f"{cand['snapshot_id']}.json", cand)
                old = now["channels"][channel]["snapshot"]
                now["channels"][channel]["snapshot"] = cand["snapshot_id"]
                now["generation"] += 1
                self._write_channels(now)
                self._history({"generation": now["generation"], "channel": channel, "from": old, "to": cand["snapshot_id"], "actor": actor,
                               "kind": "accept", "build": build_id})
                return {"channel": channel, "snapshot": cand["snapshot_id"], "generation": now["generation"], "changed": True}
        raise Conflict(f"channel {channel} kept moving: gave up after {retries} rebases")

    # ------------------------------------------------------------ retiring a source
    def retire(self, sources: list[str], channel: str, actor: str, reason: str) -> dict:
        """Drop whole sources from `staging` or `unstable` (the package is no longer shipped). A new snapshot is written and logged; the old
        one stays, so the step can be undone. `stable` is never edited: it follows by the reviewed promotion of a staging snapshot."""
        if channel not in ("staging", "unstable"):
            raise ArtifactError("only staging and unstable are edited directly; stable follows by promotion")
        if not sources or not actor or not reason:
            raise ArtifactError("retiring needs the sources, an actor and a reason")
        with self._lock():
            now = self.channels()
            base = self.snapshot(now["channels"][channel]["snapshot"])
            if base is None:
                return {"channel": channel, "changed": False, "removed": []}
            kept = [p for p in base["packages"] if p["source"] not in sources]
            removed = sorted(p["package"] for p in base["packages"] if p["source"] in sources)
            if not removed:
                return {"channel": channel, "changed": False, "removed": []}
            cand = {**base, "previous": base["snapshot_id"], "packages": kept,
                    "sources": {k: v for k, v in base["sources"].items() if k not in sources},
                    "builds": sorted({p["build_id"] for p in kept}), "validation": []}
            cand["snapshot_id"] = snapshot_id(cand)
            jsonschema.validate(cand, _schema("snapshot"))
            _write_once(self.root / "snapshots" / f"{cand['snapshot_id']}.json", cand)
            old = now["channels"][channel]["snapshot"]
            now["channels"][channel]["snapshot"] = cand["snapshot_id"]
            now["generation"] += 1
            self._write_channels(now)
            self._history({"generation": now["generation"], "channel": channel, "from": old, "to": cand["snapshot_id"], "actor": actor,
                           "kind": "retire", "sources": sorted(sources), "reason": reason})
            return {"channel": channel, "changed": True, "removed": removed, "snapshot": cand["snapshot_id"], "generation": now["generation"]}

    # ------------------------------------------------------------ manual promotion
    def promote(self, snapshot_id_: str, actor: str, evidence: str, channel: str = "stable", dry_run: bool = False) -> dict:
        """Point `stable` at an exact, previously *accepted staging* snapshot. No rebuild, no re-resolution: the bytes are the tested bytes."""
        if channel != "stable":
            raise ArtifactError("only `stable` is promoted manually; staging and unstable advance automatically")
        if not actor or not evidence:
            raise ArtifactError("a promotion needs an actor and a reference to the evidence")
        snap = self.snapshot(snapshot_id_)
        if snap is None or snapshot_id(snap) != snapshot_id_:
            raise ArtifactError(f"unknown or corrupt snapshot {snapshot_id_}")
        if snap["base"] != "trixie":
            raise ArtifactError("stable is Debian-Stable based: a sid snapshot can never be promoted into it")
        tested = [h for h in self.history() if h["channel"] == "staging" and h["to"] == snapshot_id_]
        if not tested:
            raise ArtifactError(f"{snapshot_id_} was never accepted into staging: only a snapshot that was run in staging can be promoted")
        problems = self.verify_snapshot(snapshot_id_)
        if problems:
            raise ArtifactError(f"snapshot verification failed: {problems[0]}")
        with self._lock():
            cur = self.channels()
            current = self.snapshot(cur["channels"]["stable"]["snapshot"])
            if current and current["snapshot_id"] == snapshot_id_:
                return {"changed": False, "snapshot": snapshot_id_}
            if current:
                have = {(p["package"], p["architecture"]): p["version"] for p in current["packages"]}
                for p in snap["packages"]:
                    k = (p["package"], p["architecture"])
                    if k in have and not compare_versions(p["version"], "ge", have[k]):
                        raise ArtifactError(f"promotion would downgrade {p['package']} from {have[k]} to {p['version']}")
            plan = {"channel": "stable", "from": cur["channels"]["stable"]["snapshot"], "to": snapshot_id_, "actor": actor, "evidence": evidence, "dry_run": dry_run}
            if dry_run:
                return plan
            cur["channels"]["stable"]["snapshot"] = snapshot_id_
            cur["generation"] += 1
            self._write_channels(cur)
            self._history({"generation": cur["generation"], "channel": "stable", "from": plan["from"], "to": snapshot_id_, "actor": actor, "kind": "promote", "evidence": evidence})
            return {**plan, "changed": True, "generation": cur["generation"]}

    # ------------------------------------------------------------ verification
    def verify_snapshot(self, sid: str, check_files: Callable[[dict], bool] | None = None) -> list[str]:
        problems: list[str] = []
        try:
            snap = self.snapshot(sid)
            jsonschema.validate(snap, _schema("snapshot"))
        except (OSError, ValueError, jsonschema.ValidationError) as e:
            return [f"unreadable or invalid: {str(e)[:100]}"]
        if snapshot_id(snap) != sid:
            problems.append("snapshot_id does not match the content (tampered)")
        seen: dict[tuple, str] = {}
        for p in snap["packages"]:
            k = (p["package"], p["architecture"])
            if k in seen:
                problems.append(f"{k} appears twice")
            seen[k] = p["version"]
            try:
                b = self.build(p["build_id"])
            except OSError:
                problems.append(f"{p['package']}: build {p['build_id'][:19]} is missing")
                continue
            if b["target"] != snap["base"]:
                problems.append(f"{p['package']}: built for {b['target']}, snapshot is {snap['base']}")
            if not any(q["package"] == p["package"] and q["sha256"] == p["sha256"] for q in b["packages"]):
                problems.append(f"{p['package']}: not in its build manifest with this digest")
            if check_files and not check_files(p):
                problems.append(f"{p['package']}: asset {p['uri']} is missing or its digest differs")
        if snap["previous"] and not (self.root / "snapshots" / f"{snap['previous']}.json").exists():
            problems.append(f"previous snapshot {snap['previous']} missing")
        return problems

    # ------------------------------------------------------------ deployment bookkeeping (APT publisher, phase 7)
    def deployed(self) -> dict:
        p = self.root / "deployed.json"
        return json.loads(p.read_text()) if p.exists() else {"generation": -1, "channels": {}}

    def state(self) -> dict:
        d, c = self.deployed(), self.channels()
        pending = [ch for ch in CHANNELS if d["channels"].get(ch) != c["channels"][ch]["snapshot"]]       # nothing to deploy for an empty channel
        return {"desired_generation": c["generation"], "deployed_generation": d["generation"], "pending": bool(pending), "channels_pending": pending}

    def mark_deployed(self, generation: int) -> None:
        with self._lock():
            d, c = self.deployed(), self.channels()
            if generation < d["generation"]:
                raise ArtifactError(f"stale publication: generation {generation} is older than the deployed {d['generation']}")
            if generation > c["generation"]:
                raise ArtifactError("cannot mark a generation that does not exist as deployed")
            at_gen = {ch: c["channels"][ch]["snapshot"] for ch in CHANNELS} if generation == c["generation"] else None
            if at_gen is None:
                raise ArtifactError("only the current generation can be marked deployed (a newer pointer already exists)")
            tmp = self.root / "deployed.json.tmp"
            tmp.write_text(json.dumps({"generation": generation, "channels": at_gen}, indent=1, sort_keys=True))
            os.replace(tmp, self.root / "deployed.json")

    # ------------------------------------------------------------ status page (derived, nothing hardcoded)
    def render_status(self, site: Path) -> None:
        site.mkdir(parents=True, exist_ok=True)
        c, rows, data = self.channels(), [], {"state": self.state(), "channels": {}}
        for ch in CHANNELS:
            snap = self.snapshot(c["channels"][ch]["snapshot"])
            pk = [] if snap is None else snap["packages"]
            data["channels"][ch] = {"base": c["channels"][ch]["base"], "snapshot": c["channels"][ch]["snapshot"],
                                    "packages": {f"{p['package']}:{p['architecture']}": p["version"] for p in pk}}
            rows.append(f"<h2>{ch} ({c['channels'][ch]['base']}) — {c['channels'][ch]['snapshot'] or 'empty'}</h2><table>" +
                        "".join(f"<tr><td>{p['package']}</td><td>{p['architecture']}</td><td>{p['version']}</td><td>{p['sha256'][:12]}</td></tr>" for p in pk) + "</table>")
        (site / "packages.json").write_text(json.dumps(data, indent=1, sort_keys=True))
        st = data["state"]
        (site / "index.html").write_text("<!doctype html><meta charset=utf-8><title>Menta channels</title>"
                                         f"<p>desired generation {st['desired_generation']}, deployed {st['deployed_generation']}"
                                         f"{' — <b>deployment pending</b>' if st['pending'] else ''}</p>" + "".join(rows))


def manifest_from_bundle(bundle: Path, body: dict, authorization_id: str, results: list[Result], uri_for: Callable[[Path], str]) -> dict:
    """Build manifest of a VERIFIED worker bundle: identities come from the .debs' own control data, never from file names.
    Debug-symbol packages are not part of the channel content."""
    import subprocess
    from debian.deb822 import Deb822
    cand = body["candidate"]
    pk = []
    for deb in sorted(bundle.glob("*.deb")):
        c = Deb822(subprocess.run(["dpkg-deb", "-f", str(deb)], capture_output=True, text=True, check=True).stdout)
        if c["Package"].endswith("-dbgsym"):
            continue
        pk.append({"package": c["Package"], "version": c["Version"], "architecture": c["Architecture"], "source": c.get("Source", c["Package"]).split()[0],
                   "build_id": body["candidate_id"], "file": deb.name, "size": deb.stat().st_size,
                   "sha256": hashlib.sha256(deb.read_bytes()).hexdigest(), "uri": uri_for(deb)})
    ev = [{"rule": r.rule_id, "status": r.status, "summary": r.summary[:160]} for r in results]
    bpo = next((r.evidence.get("backports", []) for r in results if r.rule_id == "BLD-003"), [])
    rbpo = next((r.evidence.get("runtime_backports", []) for r in results if r.rule_id == "DEP-004"), [])
    return {"schema_version": 1, "build_id": body["candidate_id"], "authorization_id": authorization_id, "source_package": cand["source_package"],
            "upstream_version": cand["upstream_version"], "version": body["version"], "target": cand["target"], "build_environment": body["build_environment"],
            "architecture": cand["architecture"], "packaging_commit": cand["packaging_commit"], "source_sha256": cand["source_sha256"], "packages": pk,
            "evidence": ev, "dependencies": {"build_backports": bpo, "runtime_backports": rbpo}}
