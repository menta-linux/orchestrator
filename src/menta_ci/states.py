"""Candidate state machine (plan 4.3). Illegal transitions raise; reconciliation can resume from any state."""
from __future__ import annotations

FLOW = ("DISCOVERED", "VALIDATING", "AUTHORIZED", "DISPATCHED", "BUILT", "VERIFIED", "PUBLISHED")
HOLDING = ("FAIL", "REVIEW", "INFRA_ERROR", "BLOCKED_DEPENDENCY", "NOT_APPLICABLE", "SUPERSEDED")
ALL = FLOW + HOLDING


def can_transition(a: str, b: str) -> bool:
    if a not in ALL or b not in ALL:
        raise ValueError(f"unknown state {a!r}/{b!r}")
    if a in ("PUBLISHED", "NOT_APPLICABLE", "SUPERSEDED"):
        return False                                   # terminal
    if b in HOLDING:
        return True                                    # any live state may be held
    if a in HOLDING:
        return b in ("VALIDATING", "DISCOVERED")       # a held candidate re-enters at validation (new packaging commit / retry)
    return FLOW.index(b) == FLOW.index(a) + 1          # strictly forward, no skipping gates


def transition(a: str, b: str) -> str:
    if not can_transition(a, b):
        raise ValueError(f"illegal transition {a} -> {b}")
    return b
