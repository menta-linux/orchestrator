"""Result reconciliation (plan 4.3 / 7): a dispatch response is not proof that a worker ran or finished.

Runs are found by the correlation name carried in `run-name` (never by an id returned from the dispatch), every page is walked, each
bundle is verified against the *stored* authorization (not against what the bundle claims), duplicates must agree byte-for-byte, runs
outside the authorization window are stale, and only then do the final gates decide VERIFIED.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import authorization as au
from .candidate import sha256_file
from .results import Result
from .store import Store, StateError
from .transport import Run, Transport, TransportError

FinalGate = Callable[[Path, dict, dict], list[Result]]      # (bundle dir, authorization body, candidate record) -> results


@dataclass
class Outcome:
    state: str                                  # PENDING | VERIFIED | FAIL | REVIEW | INFRA_ERROR | IGNORED | UNKNOWN
    reason: str = ""
    results: list[Result] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def run_name(candidate_id: str) -> str:
    return f"menta-build {candidate_id}"


def artifact_name(candidate_id: str) -> str:
    return f"build-{candidate_id.split(':')[-1][:16]}"


def bundle_digest(bundle: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(bundle.iterdir()):
        h.update(f.name.encode() + b"\0" + sha256_file(f).encode() + b"\0")
    return h.hexdigest()


_SAFE = re.compile(r"^[A-Za-z0-9_.+~:-]+$")


def verify_bundle(bundle: Path, body: dict, authorization_id: str) -> tuple[dict | None, list[str]]:
    """Every claim in worker-result.json must equal the authorization on file; every file must match its recorded digest."""
    rf = bundle / "worker-result.json"
    if not rf.exists():
        return None, ["bundle has no worker-result.json"]
    try:
        res = json.loads(rf.read_text())
    except ValueError as e:
        return None, [f"worker-result.json is not valid JSON: {e}"]
    problems: list[str] = []
    if res.get("status") == "REFUSED":
        return res, [f"worker refused the authorization: {res.get('refusal')}: {str(res.get('detail'))[:120]}"]
    c = body["candidate"]
    want = {"candidate_id": body["candidate_id"], "authorization_id": authorization_id, "repository": body["repository"], "workflow": body["workflow"],
            "packaging_commit": c["packaging_commit"], "source_sha256": c["source_sha256"], "build_environment": body["build_environment"],
            "version": body["version"]}
    for k, v in want.items():
        if res.get(k) != v:
            problems.append(f"{k}: result says {res.get(k)!r}, authorization says {v!r}")
    listed = {f["name"]: f for f in res.get("files", [])}
    present = {p.name for p in bundle.iterdir() if p.name != "worker-result.json"}
    for n in sorted(set(listed) - present):
        problems.append(f"{n}: listed in the result but missing from the bundle")
    for n in sorted(present - set(listed)):
        problems.append(f"{n}: in the bundle but not listed in the result (unaccounted file)")
    for n, f in listed.items():
        if not _SAFE.match(n):
            problems.append(f"{n!r}: unsafe file name")
        elif (bundle / n).exists() and ((bundle / n).stat().st_size != f["size"] or sha256_file(bundle / n) != f["sha256"]):
            problems.append(f"{n}: size/sha256 differs from the result record")
    if res.get("status") == "BUILT":
        for ext in (".changes", ".buildinfo", ".dsc"):
            if not any(n.endswith(ext) for n in listed):
                problems.append(f"no {ext} file in a BUILT bundle")
        if not any(n.endswith(".deb") for n in listed):
            problems.append("no .deb in a BUILT bundle")
    return res, problems


def _t(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, au.FMT).replace(tzinfo=dt.timezone.utc)


def reconcile_candidate(store: Store, auth_store: au.AuthorizationStore, transport: Transport, cid: str, public_key, fetch_dir: Path,
                        final_gate: FinalGate, now: dt.datetime, dispatch_timeout: dt.timedelta = dt.timedelta(hours=2)) -> Outcome:
    rec = store.get(cid)
    if rec is None:
        return Outcome("UNKNOWN", "no such candidate: a result for an unknown candidate is rejected")
    if rec["state"] != "DISPATCHED":
        return Outcome("IGNORED", f"candidate is {rec['state']}, not DISPATCHED: stale or already reconciled")
    record = auth_store.get(rec["authorization_id"])
    try:
        body = au.verify(record, public_key, _t(record["body"]["issued_at"]))     # authenticity at issue time; the window is checked per run
    except au.AuthorizationError as e:
        store.transition(cid, "REVIEW", f"stored authorization invalid: {e}", expect="DISPATCHED")
        return Outcome("REVIEW", str(e))
    repo, workflow = body["repository"], body["workflow"]
    notes: list[str] = []
    runs = transport.find_runs(repo, workflow, run_name(cid))
    if not runs:
        started = _t(rec["dispatches"][-1]["at"])
        if now - started > dispatch_timeout:
            store.transition(cid, "INFRA_ERROR", f"no worker run appeared within {dispatch_timeout}", expect="DISPATCHED")
            return Outcome("INFRA_ERROR", "no worker run appeared (dispatch response lost or workflow not triggered)")
        return Outcome("PENDING", "no run visible yet")
    lo, hi = _t(body["issued_at"]), _t(body["expires_at"])
    live: list[Run] = []
    for r in runs:
        created = _t(r.created) if r.created else None
        if created and not (lo - dt.timedelta(minutes=5) <= created <= hi):
            notes.append(f"{r.run_id}: created {r.created} outside the authorization window: stale, ignored")
        else:
            live.append(r)
    if not live:      # only runs of an earlier attempt under the same correlation name: the new run may simply not be listed yet
        if now - _t(rec["dispatches"][-1]["at"]) > dispatch_timeout:
            store.transition(cid, "INFRA_ERROR", "every run is outside the authorization window", expect="DISPATCHED")
            return Outcome("INFRA_ERROR", "only stale runs found", notes=notes)
        return Outcome("PENDING", "only stale runs visible so far", notes=notes)
    if any(r.status != "completed" for r in live):
        return Outcome("PENDING", "worker still running", notes=notes)

    accepted: tuple[Run, Path, dict, str] | None = None
    rejected: list[str] = []
    infra: list[str] = []
    for r in sorted(live, key=lambda x: x.created):
        try:
            arts = [a for a in transport.list_artifacts(repo, r.run_id) if a.name == artifact_name(cid)]
        except TransportError as e:
            infra.append(f"{r.run_id}: {e}")
            continue
        if not arts:
            # a run that ends without the expected artifact is a failed/never-completed upload, whatever its conclusion says
            infra.append(f"{r.run_id}: conclusion {r.conclusion or 'none'}, no artifact {artifact_name(cid)}")
            continue
        if arts[0].expired:
            infra.append(f"{r.run_id}: artifact expired before reconciliation")
            continue
        dest = fetch_dir / r.run_id
        try:
            transport.download_artifact(repo, arts[0], dest)
        except TransportError as e:
            infra.append(f"{r.run_id}: {e}")
            continue
        res, problems = verify_bundle(dest, body, rec["authorization_id"])
        if problems:
            rejected.append(f"{r.run_id}: " + "; ".join(problems[:4]))
            continue
        dg = bundle_digest(dest)
        if accepted is None:
            accepted = (r, dest, res, dg)
        elif accepted[3] == dg:
            notes.append(f"{r.run_id}: duplicate run with an identical bundle: ignored")
        else:
            store.transition(cid, "REVIEW", f"runs {accepted[0].run_id} and {r.run_id} produced different bytes", expect="DISPATCHED")
            return Outcome("REVIEW", f"duplicate runs disagree ({accepted[0].run_id} vs {r.run_id}): nothing accepted", notes=notes)
    if accepted is None:
        if rejected:
            store.transition(cid, "REVIEW", "worker result rejected: " + rejected[0][:200], expect="DISPATCHED", evidence={**rec["evidence"], "rejected": rejected})
            return Outcome("REVIEW", rejected[0], notes=notes)
        store.transition(cid, "INFRA_ERROR", infra[0][:200] if infra else "no usable result", expect="DISPATCHED", evidence={**rec["evidence"], "infra": infra})
        return Outcome("INFRA_ERROR", infra[0] if infra else "no usable result", notes=notes)
    run, bundle, res, dg = accepted
    if res["status"] != "BUILT":
        store.transition(cid, "FAIL", f"worker build failed: {res['status']}", expect="DISPATCHED", evidence={**rec["evidence"], "worker": res.get("attempts")})
        return Outcome("FAIL", f"worker reported {res['status']}", notes=notes)
    store.transition(cid, "BUILT", f"worker run {run.run_id} verified against authorization", expect="DISPATCHED",
                     evidence={**rec["evidence"], "bundle_digest": dg, "run_id": run.run_id})
    results = final_gate(bundle, body, store.get(cid))
    bad = [x for x in results if x.status in ("FAIL", "REVIEW", "INFRA_ERROR")]
    if bad:
        worst = "FAIL" if any(x.status == "FAIL" for x in bad) else "REVIEW" if any(x.status == "REVIEW" for x in bad) else "INFRA_ERROR"
        store.transition(cid, worst, f"final verification: {bad[0].rule_id} {bad[0].status}", expect="BUILT")
        return Outcome(worst, bad[0].summary, results, notes)
    store.transition(cid, "VERIFIED", "final verification passed", expect="BUILT", evidence={**store.get(cid)["evidence"], "bundle_dir": str(bundle)})
    return Outcome("VERIFIED", f"bundle {dg[:12]} verified", results, notes)


def reconcile_all(store: Store, auth_store: au.AuthorizationStore, transport: Transport, public_key, fetch_dir: Path, final_gate: FinalGate,
                  now: dt.datetime, **kw) -> dict[str, Outcome]:
    """Every DISPATCHED candidate, each isolated: one broken result never stops the others."""
    out: dict[str, Outcome] = {}
    for rec in store.all():
        if rec["state"] == "BUILT":
            # reconciliation is synchronous: a candidate found BUILT here means the run that verified it died before finishing. Hold it as a transient
            # infrastructure error so it is retried (bounded) instead of staying BUILT forever.
            store.transition(rec["candidate_id"], "INFRA_ERROR", "final verification never completed (the run died after the build was accepted)", expect="BUILT")
            out[rec["candidate_id"]] = Outcome("INFRA_ERROR", "final verification never completed: will be retried")
            continue
        if rec["state"] == "DISPATCHED":
            try:
                out[rec["candidate_id"]] = reconcile_candidate(store, auth_store, transport, rec["candidate_id"], public_key, fetch_dir, final_gate, now, **kw)
            except Exception as e:                      # noqa: BLE001 - isolation is the point
                out[rec["candidate_id"]] = Outcome("INFRA_ERROR", f"reconcile crashed: {type(e).__name__}: {e}")
                cur = store.get(rec["candidate_id"])
                if cur and cur["state"] == "BUILT":      # crashed after the build was accepted: park it so a later run can retry it
                    store.transition(rec["candidate_id"], "INFRA_ERROR", f"reconcile crashed: {type(e).__name__}: {str(e)[:150]}", expect="BUILT")
    return out
