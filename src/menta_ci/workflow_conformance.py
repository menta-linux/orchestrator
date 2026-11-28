"""Is a package repository's build.yml the standard thin worker workflow? (plan 7)

Dispatching to anything else could run arbitrary steps, publish releases or ignore authorization, which would defeat central control.
Checked structurally from the parsed YAML, never by text search.
"""
from __future__ import annotations

import re

import yaml

RUN_NAME = "menta-build ${{ substr(inputs.candidate_id, 7, 16) }}"


def conformance_problems(text: str, org: str = "menta-linux") -> list[str]:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return [f"not valid YAML: {str(e).splitlines()[0]}"]
    if not isinstance(doc, dict):
        return ["workflow is not a mapping"]
    out: list[str] = []
    on = doc.get(True, doc.get("on"))                       # PyYAML reads the key `on` as boolean True
    triggers = set(on) if isinstance(on, dict) else {on} if isinstance(on, str) else set(on or [])
    if triggers != {"workflow_dispatch"}:
        out.append(f"triggers must be exactly workflow_dispatch (found {sorted(map(str, triggers))}): packaging repositories never discover or react on their own")
    inputs = (on.get("workflow_dispatch") or {}).get("inputs", {}) if isinstance(on, dict) and isinstance(on.get("workflow_dispatch"), dict) else {}
    if set(inputs) != {"candidate_id", "authorization_id"}:
        out.append(f"inputs must be exactly candidate_id and authorization_id (found {sorted(inputs)})")
    else:
        for k, v in inputs.items():
            if not (isinstance(v, dict) and v.get("required") is True and v.get("type") == "string"):
                out.append(f"input {k} must be a required string")
    if doc.get("permissions") != {"contents": "read"}:
        out.append(f"top-level permissions must be exactly {{contents: read}} (found {doc.get('permissions')!r})")
    if doc.get("run-name") != RUN_NAME:
        out.append("run-name must carry the correlation id used by reconciliation")
    jobs = doc.get("jobs") or {}
    if len(jobs) != 1:
        out.append(f"exactly one job calling the shared worker is allowed (found {len(jobs)})")
        return out
    job = next(iter(jobs.values()))
    uses = job.get("uses", "")
    m = re.fullmatch(rf"{re.escape(org)}/orchestrator/\.github/workflows/build-worker\.yml@([0-9a-f]{{40}})", str(uses))
    if not m:
        out.append(f"job must call {org}/orchestrator/.github/workflows/build-worker.yml pinned to a full commit SHA (found {uses!r})")
    extra = set(job) - {"uses", "with", "name"}
    if extra:
        out.append(f"job may only use `uses` and `with` (found {sorted(extra)}): no custom steps, secrets, permissions or environments")
    w = job.get("with") or {}
    want = {"candidate_id": "${{ inputs.candidate_id }}", "authorization_id": "${{ inputs.authorization_id }}"}
    for k, v in want.items():
        if w.get(k) != v:
            out.append(f"with.{k} must be {v}")
    if m and w.get("orchestrator_sha") != m.group(1):
        out.append("with.orchestrator_sha must equal the commit pinned in `uses`")
    if set(w) - {*want, "orchestrator_sha"}:
        out.append(f"unexpected with: {sorted(set(w) - {*want, 'orchestrator_sha'})}")
    return out
