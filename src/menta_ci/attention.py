"""What needs a human: the one place failures are surfaced. Everything else is automatic and silent."""
from __future__ import annotations

from .store import Store

NEEDS_HUMAN = ("FAIL", "REVIEW", "INFRA_ERROR", "BLOCKED_DEPENDENCY")
HINT = {
    "FAIL": "a gate failed (a patch no longer applies, ownership or ABI problem, build error): fix the packaging in the repository",
    "REVIEW": "the pipeline could not decide on its own: read the reason and adjust the packaging or debian/menta-ci.toml",
    "INFRA_ERROR": "an infrastructure problem (network, runner, archive): usually clears on the next run; look if it repeats",
    "BLOCKED_DEPENDENCY": "build dependencies cannot be satisfied from Debian and Menta's channel: a prerequisite package is missing or too old",
}


def collect(store: Store, current: set[str] | None = None) -> list[dict]:
    """Latest candidate per (repository, target) that is stuck in a state a human has to look at. With `current` (the candidate ids the latest weekly
    run still considers), a stuck record nothing refers to any more (the package moved on, e.g. its release policy changed) is not reported."""
    latest: dict[tuple, dict] = {}
    for rec in store.all():
        cand = rec.get("candidate", {})
        key = (rec.get("repo", ""), cand.get("target", ""))
        if key not in latest or rec["history"][-1]["at"] >= latest[key]["history"][-1]["at"]:
            latest[key] = rec
    return [r for r in latest.values() if r["state"] in NEEDS_HUMAN and (current is None or r["candidate_id"] in current)]


def render(items: list[dict], upstream_problems: list[tuple[str, str]] = ()) -> str:
    if not items and not upstream_problems:
        return ""
    lines = ["Menta CI needs attention. Everything not listed here is up to date or updating by itself.", ""]
    for r in sorted(items, key=lambda r: (r["state"], r.get("repo", ""))):
        cand = r.get("candidate", {})
        why = r["history"][-1]["reason"]
        findings = [f for f in (r.get("evidence", {}).get("preflight") or []) if isinstance(f, dict) and f.get("status") in ("FAIL", "REVIEW", "INFRA_ERROR")]
        detail = "; ".join(f"{f['rule']}: {f['summary']}" for f in findings[:3])
        lines.append(f"- **{r.get('repo', '?')}** `{r.get('version', '?')}` ({cand.get('target', '?')}): `{r['state']}` — {detail or why}")
    for repo, why in upstream_problems:
        lines.append(f"- **{repo}**: upstream cannot be resolved — {why}")
    kinds = sorted({r["state"] for r in items})
    if kinds:
        lines += ["", *[f"`{k}`: {HINT[k]}." for k in kinds]]
    return "\n".join(lines) + "\n"
