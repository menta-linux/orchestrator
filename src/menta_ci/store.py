"""Durable candidate state (plan 4.3): JSON records on disk, written atomically under an exclusive lock.

Stands in for the manifests in `artifacts` (Phase 6): the orchestrator keeps no state of its own between runs. Transitions are
compare-and-swap against the state the caller believes it is in, so two overlapping runs cannot both claim the same step.
"""
from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path

from .candidate import canonical
from .states import can_transition

# a held candidate is retried when only the *environment* changed for these (the archive may now satisfy it), never for FAIL
ENV_RETRY = ("REVIEW", "BLOCKED_DEPENDENCY")
GOOD = ("BUILT", "VERIFIED", "PUBLISHED")
IN_FLIGHT = ("VALIDATING", "AUTHORIZED", "DISPATCHED")
RULES_REVISION = 5          # bump whenever a rule changes so that a candidate that FAILED under an older rule set is judged again (2: PKG-002 treats unversioned-SONAME modules as private; 3: snapshots carry their meson subprojects; 4: and are compared with their own kind; 5: Ubuntu .ddeb symbol files are not part of a bundle)
STALE_VALIDATION = dt.timedelta(hours=6)          # longest plausible preflight; beyond it the run was killed or timed out


class StateError(Exception):
    pass


def dedupe_key(c: dict) -> str:
    """Identity of the *work* (everything but the archive snapshot): same key = same defect or same result."""
    fields = {k: c[k] for k in ("source_package", "upstream_version", "source_sha256", "packaging_commit", "target", "architecture", "policy_digest")}
    return hashlib.sha256(canonical(fields)).hexdigest()


def now_iso(clock=None) -> str:
    return (clock() if clock else dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, root: Path, clock=None):
        self.root, self.clock = root, clock
        (root / "candidates").mkdir(parents=True, exist_ok=True)
        (root / "sources").mkdir(exist_ok=True)

    @contextmanager
    def _lock(self):
        with open(self.root / ".lock", "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _path(self, cid: str) -> Path:
        return self.root / "candidates" / (cid.replace(":", "_") + ".json")

    def _write(self, p: Path, doc: dict) -> None:
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, sort_keys=True, indent=1))
        os.replace(tmp, p)

    def get(self, cid: str) -> dict | None:
        p = self._path(cid)
        return json.loads(p.read_text()) if p.exists() else None

    def all(self) -> list[dict]:
        return [json.loads(p.read_text()) for p in sorted((self.root / "candidates").glob("*.json"))]

    def find_key(self, key: str) -> list[dict]:
        return [r for r in self.all() if r["key"] == key]

    def create(self, candidate_id: str, candidate: dict, repo: str, version: str, env_digest: str) -> dict:
        """Create DISCOVERED unless this exact candidate already exists (duplicate discovery is a no-op, not a second record)."""
        with self._lock():
            cur = self.get(candidate_id)
            if cur:
                return cur
            rec = {"candidate_id": candidate_id, "candidate": candidate, "key": dedupe_key(candidate), "repo": repo, "version": version,
                   "environment_digest": env_digest, "state": "DISCOVERED", "history": [{"to": "DISCOVERED", "at": now_iso(self.clock), "reason": "discovered"}],
                   "dispatches": [], "authorization_id": "", "evidence": {}, "rules_revision": RULES_REVISION}
            self._write(self._path(candidate_id), rec)
            return rec

    def transition(self, cid: str, new: str, reason: str, expect: str | None = None, **fields) -> dict:
        with self._lock():
            rec = self.get(cid)
            if rec is None:
                raise StateError(f"unknown candidate {cid}")
            if expect is not None and rec["state"] != expect:
                raise StateError(f"stale transition: expected {expect}, record is {rec['state']}")
            if not can_transition(rec["state"], new):
                raise StateError(f"illegal transition {rec['state']} -> {new}")
            rec["history"].append({"from": rec["state"], "to": new, "at": now_iso(self.clock), "reason": reason[:300]})
            rec["state"] = new
            rec.update(fields)
            self._write(self._path(cid), rec)
            return rec

    def update(self, cid: str, **fields) -> dict:
        with self._lock():
            rec = self.get(cid)
            rec.update(fields)
            self._write(self._path(cid), rec)
            return rec

    def add_dispatch(self, cid: str, entry: dict) -> dict:
        """Record a dispatch attempt; refuses a second *live* dispatch for the same candidate (duplicate-dispatch guard)."""
        with self._lock():
            rec = self.get(cid)
            if rec["state"] != "AUTHORIZED":
                raise StateError(f"cannot dispatch from {rec['state']}: only an AUTHORIZED candidate is dispatched, once")
            rec["dispatches"].append(entry)
            rec["history"].append({"from": "AUTHORIZED", "to": "DISPATCHED", "at": now_iso(self.clock), "reason": f"dispatched ({entry.get('transport', '?')})"})
            rec["state"] = "DISPATCHED"
            self._write(self._path(cid), rec)
            return rec

    # ------------------------------------------------------------ when is work needed?
    def _age(self, rec: dict) -> dt.timedelta:
        now = dt.datetime.strptime(now_iso(self.clock), "%Y-%m-%dT%H:%M:%SZ")
        return now - dt.datetime.strptime(rec["history"][-1]["at"], "%Y-%m-%dT%H:%M:%SZ")

    def needs_work(self, candidate: dict, candidate_id: str, env_digest: str) -> tuple[bool, str]:
        recs = self.find_key(dedupe_key(candidate))
        for r in recs:
            # a run that was killed or timed out leaves its candidate VALIDATING forever: after the longest plausible validation, treat it as crashed
            if r["state"] == "VALIDATING" and self._age(r) > STALE_VALIDATION:
                self.transition(r["candidate_id"], "INFRA_ERROR", "validation never finished (the run was killed or timed out)", expect="VALIDATING")
        recs = self.find_key(dedupe_key(candidate))
        if not recs:
            return True, "new work"
        if any(r["state"] in GOOD for r in recs):
            return False, "already built and verified for these exact inputs"
        if any(r["state"] in IN_FLIGHT or r["state"] == "DISCOVERED" for r in recs):
            return False, "already in flight"
        last = max(recs, key=lambda r: r["history"][-1]["at"])
        transient = lambda st, why: (st == "FAIL" and "worker build failed: REFUSED" in why) or (st == "REVIEW" and why.startswith(("final verification: BLD-002", "delivery refused")))
        refused = transient(last["state"], last["history"][-1]["reason"])
        if last["state"] in ("FAIL", "REVIEW") and not refused and last.get("rules_revision", 1) < RULES_REVISION:
            return True, "held under an older rule set: judged again"
        if last["state"] == "FAIL" and not refused:
            return False, "failed deterministically for these exact inputs: a packaging, source or policy change is required"
        if last["state"] == "INFRA_ERROR" or refused:            # transient by definition (a worker refusal is a disagreement of ours, not a verdict on the package)
            n = sum(1 for r in recs for h in r["history"] if h["to"] == "INFRA_ERROR" or transient(h["to"], h["reason"]))
            return (n < 3, f"INFRA_ERROR retry {n}/3" if n < 3 else "infrastructure retry budget exhausted: needs a maintainer")
        if last["state"] in ENV_RETRY and last["environment_digest"] != env_digest:
            return True, f"previously {last['state']}; the archive environment changed"
        if last["state"] in ENV_RETRY:
            return False, f"{last['state']} with an unchanged environment: waiting for maintainer or archive change"
        return False, f"state {last['state']}"

    # ------------------------------------------------------------ upstream asset tamper detection
    def note_source(self, source: str, upstream: str, sha256: str) -> tuple[bool, str]:
        """First sighting is recorded; a *different* digest later under the same version is quarantined, never accepted."""
        with self._lock():
            p = self.root / "sources" / f"{source}__{upstream}.cd2.json"
            if p.exists():
                seen = json.loads(p.read_text())
                return (seen["sha256"] == sha256), seen["sha256"]
            self._write(p, {"source": source, "upstream": upstream, "sha256": sha256, "first_seen": now_iso(self.clock)})
            return True, sha256
