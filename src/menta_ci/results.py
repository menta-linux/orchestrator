"""Structured result protocol (plan 5.5). Deterministic: no timestamps in decisions."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from importlib import resources

import jsonschema

STATUSES = ("PASS", "INFO", "FAIL", "REVIEW", "INFRA_ERROR", "NOT_APPLICABLE")
# severity order used to reduce many results to one verdict
_ORDER = {"PASS": 0, "NOT_APPLICABLE": 0, "INFO": 0, "REVIEW": 2, "FAIL": 3, "INFRA_ERROR": 4}


@dataclass
class Result:
    rule_id: str
    status: str
    target: str
    summary: str
    evidence: dict = field(default_factory=dict)
    expected: str = ""
    actual: str = ""
    baseline_digest: str = ""
    candidate_digest: str = ""
    tool: str = ""
    reproduction: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"bad status {self.status!r}")

    def to_dict(self) -> dict:
        return asdict(self)


def load_schema(name: str) -> dict:
    return json.loads(resources.files("menta_ci").joinpath(f"schemas/{name}").read_text())


def validate_results(results: list[Result]) -> None:
    schema = load_schema("result.schema.json")
    for r in results:
        jsonschema.validate(r.to_dict(), schema)


def verdict(results: list[Result]) -> str:
    """Worst status wins; an empty list is NOT a pass (missing tests are not passes)."""
    if not results:
        return "REVIEW"
    worst = max(results, key=lambda r: _ORDER[r.status])
    return worst.status if _ORDER[worst.status] > 0 else "PASS"


def exit_code(v: str) -> int:
    return {"PASS": 0, "FAIL": 1, "REVIEW": 2, "INFRA_ERROR": 3}.get(v, 0)
