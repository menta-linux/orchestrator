"""Status page: one row per source package comparing what Menta ships per channel with Debian and with upstream. Read-only, static HTML.

Inputs are injected so the page is testable offline: Menta versions come from the artifacts repository (channels.json -> snapshots),
Debian versions from the signed trixie/unstable indices, the upstream version from each package's own debian/watch (uscan)."""
from __future__ import annotations

import datetime as dt
import html
import json
import re
from pathlib import Path
from typing import Callable

from .artifacts_layer import ArtifactStore
from .debian import compare_versions

CHANNEL_COLUMNS = (("stable", "Menta stable"), ("staging", "Menta staging"), ("unstable", "Menta unstable"))


def menta_versions(artifacts: Path) -> dict[str, dict[str, str]]:
    """{source: {channel: highest version}} straight from the committed channel snapshots."""
    store = ArtifactStore(artifacts)
    out: dict[str, dict[str, str]] = {}
    for ch, ptr in store.channels()["channels"].items():
        snap = store.snapshot(ptr["snapshot"]) if ptr.get("snapshot") else None
        for p in (snap or {}).get("packages", []):
            cur = out.setdefault(p["source"], {}).get(ch)
            if cur is None or compare_versions(p["version"], "gt", cur):
                out[p["source"]][ch] = p["version"]
    return out


def debian_versions(snapshot, suite: str, sources: set[str]) -> dict[str, str]:
    """Highest version Debian ships for each source (via its binary packages' Source field) in one suite of an archive snapshot."""
    snap = snapshot.suites[suite]
    out: dict[str, str] = {}
    for name, (_prio, _ess, src) in snap.meta.items():
        src = src or name
        if src not in sources:
            continue
        for (n, _arch), versions in ((k, v) for k, v in snap.index.items() if k[0] == name):
            for v in (re.sub(r"\+b\d+$", "", x) for x in versions):          # binNMU suffix belongs to the binary, not the source
                if src not in out or compare_versions(v, "gt", out[src]):
                    out[src] = v
    return out


def _upstream_part(version: str) -> str:
    return version.split(":", 1)[-1].rsplit("-", 1)[0]


def behind(menta: str | None, upstream: str | None) -> bool:
    """True when upstream has a release newer than the upstream part of what Menta ships (git snapshots are not 'behind' a release they follow)."""
    if not menta or not upstream:
        return False
    return compare_versions(upstream, "gt", _upstream_part(menta).split("+")[0].split("~")[0])


def build_rows(menta: dict, deb_stable: dict, deb_unstable: dict, upstream: dict, sources: list[str]) -> list[dict]:
    rows = []
    for s in sorted(sources):
        m = menta.get(s, {})
        rows.append({"source": s, "menta_stable": m.get("stable"), "debian_stable": deb_stable.get(s), "menta_staging": m.get("staging"),
                     "menta_unstable": m.get("unstable"), "debian_unstable": deb_unstable.get(s), "upstream": upstream.get(s),
                     "upstream_newer": behind(m.get("staging") or m.get("unstable"), upstream.get(s))})
    return rows


COLS = (("source", "Package"), ("menta_stable", "Menta stable"), ("debian_stable", "Debian stable (trixie)"), ("menta_staging", "Menta staging"),
        ("menta_unstable", "Menta unstable"), ("debian_unstable", "Debian unstable (sid)"), ("upstream", "Upstream release"))


def render(rows: list[dict], generated: str, generation: int | None = None) -> str:
    e = html.escape
    head = "".join(f"<th>{e(t)}</th>" for _, t in COLS)
    body = []
    for r in rows:
        cells = []
        for k, _ in COLS:
            v = r.get(k)
            cls = ' class="newer"' if k == "upstream" and r["upstream_newer"] else (' class="none"' if v is None else "")
            cells.append(f"<td{cls}>{e(v) if v else '&ndash;'}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    gen = f" · channels generation {generation}" if generation is not None else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Menta Linux package status</title>
<style>
body{{font:14px system-ui,sans-serif;margin:2rem;color:#1b1f24;background:#fff}}
table{{border-collapse:collapse;width:100%}} th,td{{border-bottom:1px solid #d0d7de;padding:.4rem .6rem;text-align:left;font-variant-numeric:tabular-nums}}
th{{background:#f6f8fa;position:sticky;top:0}} td:first-child{{font-weight:600}} .none{{color:#8c959f}} .newer{{background:#fff8c5}}
@media (prefers-color-scheme:dark){{body{{background:#0d1117;color:#e6edf3}} th{{background:#161b22}} td,th{{border-color:#30363d}} .newer{{background:#3a2f00}} .none{{color:#6e7681}}}}
</style></head><body>
<h1>Menta Linux package status</h1>
<p>Generated {e(generated)}{gen}. Highlighted upstream cells: a release newer than the one Menta packages. &ndash; = not present.</p>
<table><thead><tr>{head}</tr></thead><tbody>
{chr(10).join(body)}
</tbody></table></body></html>
"""


def build_site(artifacts: Path, repos_dir: Path, out: Path, deb_stable_provider: Callable[[set[str]], dict], deb_unstable_provider: Callable[[set[str]], dict],
               upstream_provider: Callable[[Path], str | None], now: dt.datetime | None = None) -> dict:
    """Write out/index.html and out/status.json. A package whose upstream lookup fails shows no upstream value (never a stale one)."""
    menta = menta_versions(artifacts)
    from .discovery import local_repos, check
    enrolled = {}
    for r in local_repos(repos_dir):
        c = check(r)                                  # only properly enrolled repositories: obsolete or non-standard ones are not listed
        if c.enrolled and c.source_package:
            enrolled[c.source_package] = repos_dir / r.name
    sources = sorted(set(menta) | set(enrolled))
    up = {}
    for s, d in enrolled.items():
        try:
            up[s] = upstream_provider(d)
        except Exception:
            up[s] = None
    rows = build_rows(menta, deb_stable_provider(set(sources)), deb_unstable_provider(set(sources)), up, sources)
    out.mkdir(parents=True, exist_ok=True)
    gen = ArtifactStore(artifacts).channels().get("generation")
    stamp = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    (out / "index.html").write_text(render(rows, stamp, gen))
    (out / "status.json").write_text(json.dumps({"generated": stamp, "generation": gen, "packages": rows}, indent=1, sort_keys=True))
    return {"packages": len(rows), "out": str(out)}
