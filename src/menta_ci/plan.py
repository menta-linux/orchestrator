"""menta-ci plan: discovery -> upstream resolution (debian/watch via uscan) -> dependency analysis. Read-only, dry-run."""
from __future__ import annotations

import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from . import archive, discovery, dose, menta_toml
from .build import resolve_chain
from .debian import compare_versions
from .graph import SourceNode, build_graph, load_source
from .targets import Target, load_targets

_VERSION_OK = re.compile(r"^[0-9][0-9A-Za-z.+~:-]*$")


@dataclass
class Upstream:
    state: str            # newer | up-to-date | older | error | malformed-watch | no-watch
    current: str = ""
    latest: str = ""
    url: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return dict(vars(self))


def resolve_upstream(pkg_repo: Path, timeout: int = 90) -> Upstream:
    """The version authority is uscan, driven by the package's one switch (debian/menta-ci.toml release_policy) through a generated watch,
    or by an explicit debian/watch. A watch that yields nonsense is reported, never trusted or 'fixed'."""
    import tempfile
    from . import upstream_watch
    explicit = (pkg_repo / "debian/watch").exists()
    if not explicit and not (pkg_repo / "debian/menta-ci.toml").exists():
        return Upstream("no-watch", detail="no debian/watch and no debian/menta-ci.toml")
    if explicit and re.search(r"mode=git", (pkg_repo / "debian/watch").read_text()):
        # an explicit git-HEAD watch is a snapshot source: it must be declared with the switch
        try:
            policy = menta_toml.load(pkg_repo / "debian").release_policy
        except menta_toml.ConfigError as e:
            return Upstream("error", detail=f"debian/menta-ci.toml invalid: {e}")
        if policy != "snapshot":
            return Upstream("needs-policy", detail="debian/watch tracks git HEAD; set release_policy = \"snapshot\" in debian/menta-ci.toml "
                                                   "or switch the watch to releases/tags")
    try:
        with tempfile.TemporaryDirectory() as td:
            extra = upstream_watch.uscan_args(pkg_repo, Path(td))
            p = subprocess.run(["uscan", *extra, "--dehs", "--report", "--no-download"], cwd=pkg_repo, capture_output=True, text=True, timeout=timeout)
    except (upstream_watch.WatchError, menta_toml.ConfigError, OSError) as e:
        return Upstream("error", detail=f"cannot derive the upstream watch: {str(e)[:250]}")
    return interpret_dehs(p.stdout, p.returncode, p.stderr)


def interpret_dehs(raw: str, rc: int = 0, stderr: str = "") -> Upstream:
    # `uscan --report` prints a human-readable preamble before the XML when a newer version exists: take the <dehs> document only
    m = re.search(r"<dehs>.*?</dehs>", raw, re.S)
    raw = m.group(0) if m else raw.strip()
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return Upstream("error", detail=f"uscan produced unparsable output (rc={rc}): {(raw or stderr)[:200]}")
    g = lambda t: (root.findtext(t) or "").strip()
    cur, latest, url, status = g("debian-uversion"), g("upstream-version"), g("upstream-url"), g("status")
    if root.find("warnings") is not None or root.find("errors") is not None:
        return Upstream("error", cur, detail=" ".join((root.findtext("warnings") or root.findtext("errors") or "").split())[:300])
    if latest and (not _VERSION_OK.match(latest) or len(latest) > 64):
        return Upstream("malformed-watch", cur, latest[:60] + ("..." if len(latest) > 60 else ""), url[:120],
                        "uscan returned a value that is not a version: debian/watch needs fixing in the pkg-* repository")
    if "newer package available" in status:
        return Upstream("newer", cur, latest, url)
    if "up to date" in status:
        return Upstream("up-to-date", cur, latest, url)
    if "only older" in status:
        return Upstream("older", cur, latest, url, "packaged version is ahead of upstream's newest release (snapshot packaging): nothing to update")
    return Upstream("error", cur, latest, url, status or "unrecognized uscan status")


def _snapshot(t: Target, arch: str) -> archive.ArchiveSnapshot:
    return archive.capture(t, arch)


def plan(local: Path, target_names: list[str], arch: str = "amd64", offline: bool = False, with_archive: bool = True,
         policy_dir: Path | None = None) -> dict:
    targets = load_targets(policy_dir) if policy_dir else load_targets()
    repos = [(r, discovery.check(r, require_workflow=False)) for r in discovery.local_repos(local)]
    report: dict = {"architecture": arch, "repos": {}, "targets": {}, "not_enrolled": {}}
    nodes: list[SourceNode] = []
    for repo, enr in repos:
        if not enr.enrolled:
            report["not_enrolled"][repo.name] = enr.reasons
            continue
        node = load_source(local / repo.name / "debian", repo.name)
        nodes.append(node)
        up = Upstream("error", detail="offline") if offline else resolve_upstream(local / repo.name)
        report["repos"][repo.name] = {"source": node.source, "packaged_version": node.version, "upstream": up.to_dict(),
                                      "dispatchable": not enr.workflow_problems, "workflow_problems": enr.workflow_problems[:3]}
    graph = build_graph(nodes, arch)
    waves, cycles = graph.schedule()
    report["graph"] = {"waves": waves, "cycles": cycles,
                       "edges": {s: sorted(d) for s, d in sorted(graph.edges.items()) if d},
                       "ambiguous_providers": graph.ambiguous}
    for name in target_names:
        chain = _chain(targets, name)
        entry: dict = {"chain": [t.name for t in chain], "channel": chain[0].channel}
        if not with_archive or offline:
            entry["solver"] = "skipped (offline or --no-archive)"
            report["targets"][name] = entry
            continue
        snaps = {t.name: _snapshot(t, arch) for t in chain}
        native = chain[0]
        res = {}
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            nat_files = dose.write_index(snaps[native.name], td, native.permitted_suites)
            res["native"] = dose.builddebcheck(nodes, nat_files, arch)
            if len(chain) > 1:
                bpo = chain[1]
                bpo_dir = td / "bpo"
                bpo_dir.mkdir()
                bpo_files = dose.write_index(snaps[bpo.name], bpo_dir, bpo.permitted_suites)
                res["backports"] = dose.builddebcheck(nodes, bpo_files, arch)
        entry["archive"] = {t: s.manifest() for t, s in snaps.items()}
        entry["results"] = {}
        for n in nodes:
            nat = res["native"].get(n.source)
            if nat and nat.status == "ok":
                entry["results"][n.source] = {"build_deps": "satisfiable-native"}
            elif "backports" in res and (b := res["backports"].get(n.source)) and b.status == "ok":
                entry["results"][n.source] = {"build_deps": "needs-backports", "unsatisfied_native": nat.unsatisfied if nat else [],
                                              "candidates": _backport_candidates(nat.unsatisfied if nat else [], snaps[chain[1].name], chain[1])}
            else:
                entry["results"][n.source] = {"build_deps": "BLOCKED_DEPENDENCY",
                                              "unsatisfied": (res.get("backports", {}).get(n.source) or nat or dose.SolveResult("?")).unsatisfied}
        report["targets"][name] = entry
    return report


def _chain(targets: dict[str, Target], name: str) -> list[Target]:
    try:
        return resolve_chain(targets, name)
    except ValueError as e:
        raise SystemExit(str(e))


def _backport_candidates(unsat: list[str], snap: archive.ArchiveSnapshot, t: Target) -> list[dict]:
    """For each unsatisfied `name (op ver)` (alternatives split), list backports packages that satisfy it.

    Considers real packages and virtual names via Provides; version ordering is dpkg's."""
    ops = {">>": "gt", "<<": "lt", ">=": "ge", "<=": "le", "=": "eq"}
    bp = snap.suites.get(t.backports_suite)
    out, seen = [], set()
    if not bp:
        return out
    for u in unsat:
        for alt in u.split("|"):
            m = re.match(r"^\s*([a-z0-9+.-]+)(?::\w+)?(?: \((>=|<=|=|>>|<<) ([^)]+)\))?", alt)
            if not m:
                continue
            name, op, ver = m.groups()
            for (n, _a), vers in sorted(bp.index.items()):
                if n == name:
                    for v in sorted(vers):
                        if not op or compare_versions(v, ops[op], ver):
                            out.append({"package": name, "backport_version": v, "satisfies": alt.strip()})
            for prov, pver, provided in bp.provides.get(name, []):
                if not op or (provided and compare_versions(provided, ops[op], ver)):
                    out.append({"package": prov, "backport_version": pver, "provides": f"{name} (= {provided})" if provided else name,
                                "satisfies": alt.strip()})
    uniq = []
    for c in out:
        k = (c["package"], c["backport_version"], c["satisfies"])
        if k not in seen:
            seen.add(k)
            uniq.append(c)
    return uniq
