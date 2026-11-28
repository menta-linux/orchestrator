"""Dispatch protocol (plan 7): claim first, then call; inputs are identifiers only, never the build recipe."""
from __future__ import annotations

import datetime as dt

from . import authorization as au
from .reconcile import run_name
from .store import StateError, Store
from .transport import Transport, TransportError


class DispatchRefused(Exception):
    pass


def dispatch(store: Store, auth_store: au.AuthorizationStore, transport: Transport, cid: str, public_key, now: dt.datetime, ref: str = "refs/heads/main",
             dry_run: bool = False) -> dict:
    """Dispatch one AUTHORIZED candidate exactly once. The authorization is re-verified here: the orchestrator also refuses stale records."""
    rec = store.get(cid)
    if rec is None or rec["state"] != "AUTHORIZED":
        raise DispatchRefused(f"{cid}: not AUTHORIZED ({rec['state'] if rec else 'unknown'})")
    record = auth_store.get(rec["authorization_id"])
    try:
        body = au.verify(record, public_key, now)
    except au.AuthorizationError as e:
        store.transition(cid, "SUPERSEDED", f"authorization no longer valid: {e}", expect="AUTHORIZED")
        raise DispatchRefused(str(e)) from e
    inputs = {"candidate_id": cid, "authorization_id": rec["authorization_id"]}
    entry = {"at": now.strftime(au.FMT), "transport": transport.name, "repository": body["repository"], "workflow": body["workflow"], "ref": ref,
             "inputs": inputs, "run_name": run_name(cid), "run_id": None}
    if dry_run:
        return {**entry, "dry_run": True}
    store.add_dispatch(cid, entry)                        # compare-and-swap AUTHORIZED -> DISPATCHED: only one caller gets past this line
    try:
        rid = transport.dispatch(body["repository"], body["workflow"], ref, inputs, run_name(cid))
    except TransportError as e:
        store.transition(cid, "INFRA_ERROR", f"dispatch failed: {e}", expect="DISPATCHED")
        raise
    if rid:
        rec = store.get(cid)
        rec["dispatches"][-1]["run_id"] = rid
        store.update(cid, dispatches=rec["dispatches"])
    return entry
