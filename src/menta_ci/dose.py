"""Build-dependency solvability via dose-builddebcheck (a real solver, not name matching)."""
from __future__ import annotations

import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from debian.deb822 import Deb822

from .archive import CACHE, ArchiveSnapshot, _decompress
from .debian import _clean, applies_to_arch
from .graph import SourceNode, _arch_matches, _profile_matches
from debian.deb822 import PkgRelation


def sources_text(nodes: list[SourceNode]) -> str:
    out = []
    for n in nodes:
        d = Deb822()
        d["Package"] = n.source
        d["Version"] = n.version
        d["Binary"] = ", ".join(sorted(n.binaries))
        d["Architecture"] = n.stanza.get("Architecture") or " ".join(sorted({b["arch"] for b in n.binaries.values()}))
        for k, v in n.build_depends.items():
            d[k] = _clean(v) if k.startswith("Build-Depends") else v
        out.append(d.dump())
    return "\n".join(out)


def _binary_relation(field_value: str, arch: str) -> str:
    """Binary stanzas carry no arch/profile restrictions: evaluate them for `arch` and render what remains."""
    kept = []
    cleaned = _clean(field_value)
    for alts in (PkgRelation.parse_relations(cleaned) if cleaned else []):
        ok = [a for a in alts if _arch_matches(a.get("arch"), arch) and _profile_matches(a.get("restrictions"), frozenset())]
        for a in ok:
            a["arch"], a["restrictions"] = None, None
        if ok:
            kept.append(ok)
    return PkgRelation.str(kept)


def in_batch_packages_text(nodes: list[SourceNode], arch: str = "amd64") -> str:
    """Model in-batch binaries from control metadata (substvars removed): enough to let them satisfy sibling build-deps."""
    out = []
    for n in nodes:
        for name, b in n.binaries.items():
            d = Deb822()
            decl = b["stanza"].get("Architecture", "all")
            if decl != "all" and not applies_to_arch(decl, arch):
                continue                                         # not built for this architecture
            # a Packages stanza names a concrete architecture: 'all' stays, every wildcard becomes the target arch
            d["Package"], d["Version"], d["Architecture"], d["Source"] = name, n.version, "all" if decl == "all" else arch, n.source
            for f in ("Depends", "Pre-Depends", "Provides", "Conflicts", "Breaks"):
                if f in b["stanza"]:
                    v = _binary_relation(b["stanza"][f], arch)
                    if v:
                        d[f] = v
            if "Multi-Arch" in b["stanza"]:
                d["Multi-Arch"] = b["stanza"]["Multi-Arch"]
            out.append(d.dump())
    return "\n".join(out)


def write_index(snapshot: ArchiveSnapshot, outdir: Path, suites: tuple[str, ...],
                only: dict[str, set[str]] | None = None) -> list[Path]:
    """Decompressed Packages files; `only[suite]` restricts that suite to the named packages (minimality experiments)."""
    files = []
    for s in suites:
        for rel, sha in sorted(snapshot.suites[s].packages.items()):
            p = outdir / f"{s}_{rel.replace('/', '_').rsplit('.', 1)[0]}"
            raw = _decompress(rel, (CACHE / sha).read_bytes())
            if only is not None and s in only:
                paras = [x for x in raw.decode(errors="replace").split("\n\n") if x.strip()]
                keep = [x for x in paras if x.startswith("Package: ") and x.split("\n", 1)[0][9:].strip() in only[s]]
                raw = ("\n\n".join(keep) + "\n").encode()
            p.write_bytes(raw)
            files.append(p)
    return files


@dataclass
class SolveResult:
    status: str                                   # ok | broken
    unsatisfied: list[str] = field(default_factory=list)


def _collect(node, key_names, acc):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in key_names and isinstance(v, str):
                acc.append(v)
            else:
                _collect(v, key_names, acc)
    elif isinstance(node, list):
        for v in node:
            _collect(v, key_names, acc)


def builddebcheck(nodes: list[SourceNode], index_files: list[Path], arch: str = "amd64",
                  checkonly: list[str] | None = None) -> dict[str, SolveResult]:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src, batch = td / "Sources", td / "Packages.batch"
        src.write_text(sources_text(nodes))
        batch.write_text(in_batch_packages_text(nodes, arch))
        cmd = ["dose-builddebcheck", "--deb-native-arch", arch, "--explain", "--failures", "--successes",
               *([f"--checkonly={','.join(c for c in checkonly)}"] if checkonly else []), *map(str, index_files), str(batch), str(src)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode not in (0, 1):
            raise RuntimeError(f"dose-builddebcheck failed rc={p.returncode}: {p.stderr[-500:]}")
        doc = yaml.safe_load(p.stdout) or {}
    out: dict[str, SolveResult] = {}
    for rep in doc.get("report", []) or []:
        unsat: list[str] = []
        _collect(rep.get("reasons"), {"unsat-dependency", "unsat-conflict", "missing"}, unsat)
        # 'missing' nests {pkg: {unsat-dependency: ...}}: the walk above already reaches those leaves
        out[rep["package"]] = SolveResult(rep["status"], sorted(set(unsat)))
    return out


def debcheck(index_files: list[Path], fg_text: str, bg_text: str = "", arch: str = "amd64") -> dict[str, SolveResult]:
    """Installability of the foreground binaries against the background archive (dose-debcheck): the client-side question."""
    with tempfile.TemporaryDirectory() as td:
        fg, bg = Path(td) / "fg", Path(td) / "bg"
        fg.write_text(fg_text)
        bg.write_text(bg_text)
        files = [f for f in index_files if f.exists() and f.stat().st_size > 0]
        cmd = ["dose-debcheck", f"--deb-native-arch={arch}", "--explain", "--failures", "--successes",
               *[x for f in [*files, bg] for x in ("--bg", str(f))], "--fg", str(fg)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode not in (0, 1):
            raise RuntimeError(f"dose-debcheck failed rc={p.returncode}: {p.stderr[-500:]}")
        doc = yaml.safe_load(p.stdout) or {}
    out: dict[str, SolveResult] = {}
    for rep in doc.get("report", []) or []:
        unsat: list[str] = []
        _collect(rep.get("reasons"), {"unsat-dependency", "unsat-conflict", "missing"}, unsat)
        out[rep["package"]] = SolveResult(rep["status"], sorted(set(unsat)))
    return out
