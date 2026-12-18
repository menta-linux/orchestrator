"""ABI-001 (abidiff) and ABI-002 (dpkg-gensymbols with the packaging's own configured check level)."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from ..detectors import elf, sharedlib
from ..ownership import Ownership
from ..results import Result

TOOL = "abidiff (libabigail); dpkg-gensymbols"


def abi001(base_root: Path, root: Path, target: str, repro: str) -> list[Result]:
    old = {l.soname: l for l in sharedlib.libs(base_root) if l.public}
    new = {l.soname: l for l in sharedlib.libs(root) if l.public}
    out: list[Result] = []
    for so in sorted(set(old) | set(new)):
        ev = {"soname": so}
        if so not in new:
            out.append(Result("ABI-001", "REVIEW", target, f"{so}: SONAME removed (transition)", ev,
                              expected="deliberate SONAME transitions come with new package names, relations and reverse-dependency tests",
                              actual=f"baseline ships {so}; candidate does not (candidate sonames: {sorted(new)})", tool=TOOL, reproduction=repro))
            continue
        if so not in old:
            out.append(Result("ABI-001", "INFO", target, f"{so}: new library (no baseline to compare)", ev, tool=TOOL, reproduction=repro))
            continue
        a, b = base_root / old[so].path, root / new[so].path
        if a.read_bytes() == b.read_bytes():
            out.append(Result("ABI-001", "PASS", target, f"{so}: binary identical to baseline", ev, tool=TOOL, reproduction=repro))
            continue
        if not (sharedlib.has_debug_info(a) and sharedlib.has_debug_info(b)):
            out.append(Result("ABI-001", "REVIEW", target, f"{so}: ABI analysis incomplete (no debug info)", ev,
                              expected="DWARF in both objects for a complete abidiff", actual="debug info missing",
                              tool=TOOL, reproduction=repro))
            continue
        cmd = ["abidiff", "--no-show-locs", "--headers-dir1", str(base_root / "usr/include"),
               "--headers-dir2", str(root / "usr/include"), str(a), str(b)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        ev.update(abidiff_rc=p.returncode, report=p.stdout.strip()[:3000])
        if p.returncode & 3:
            out.append(Result("ABI-001", "INFRA_ERROR", target, f"{so}: abidiff failed", {**ev, "stderr": p.stderr[-500:]},
                              expected="abidiff exits 0/4/8/12", actual=f"rc={p.returncode}", tool=TOOL, reproduction=" ".join(cmd)))
        elif p.returncode & 8 or (p.returncode & 4 and re.search(r"return type changed|parameter \d+ of type .* changed|type size changed", p.stdout)):
            # libabigail < 2.5 reports a changed return/parameter type as a plain change (rc 4), not as incompatible (rc 8)
            out.append(Result("ABI-001", "FAIL", target, f"{so}: ABI-incompatible change with unchanged SONAME", ev,
                              expected="no incompatible change under the same SONAME", actual="abidiff reports an incompatible change",
                              tool=TOOL, reproduction=" ".join(cmd)))
        elif p.returncode & 4:
            out.append(Result("ABI-001", "PASS", target, f"{so}: ABI-compatible changes only (additions)", ev, tool=TOOL, reproduction=" ".join(cmd)))
        else:
            out.append(Result("ABI-001", "PASS", target, f"{so}: no ABI change", ev, tool=TOOL, reproduction=" ".join(cmd)))
    return out


def _var(rules: Path, name: str, cwd: Path) -> str | None:
    out = subprocess.run(["make", "-f", str(rules), "-pn", "--no-builtin-rules", "__menta_none__"],
                         cwd=cwd, capture_output=True, text=True).stdout
    m = re.search(rf"^{re.escape(name)}\s*:?=\s*(.*)$", out, re.M)
    return m.group(1).strip() if m else None


def abi002_symbols(own: Ownership, target: str, repro: str) -> list[Result]:
    src = own.root
    assert src is not None
    files = sorted((src / "debian").glob("*.symbols")) + sorted((src / "debian").glob("*.symbols.*"))
    pkgs = sorted({f.name.split(".symbols")[0] for f in files})
    if not pkgs:
        return [Result("ABI-002", "NOT_APPLICABLE", target, "packaging ships no symbols files", {}, tool=TOOL, reproduction=repro)]
    version = subprocess.run(["dpkg-parsechangelog", "-l", "debian/changelog", "-S", "Version"], cwd=src,
                             capture_output=True, text=True).stdout.strip()
    level = _var(src / "debian" / "rules", "DPKG_GENSYMBOLS_CHECK_LEVEL", src) if (src / "debian/rules").exists() else None
    out: list[Result] = []
    for pkg in pkgs:
        payload = src / "debian" / pkg
        if not payload.is_dir():
            out.append(Result("ABI-002", "FAIL", target, f"{pkg}: symbols file exists but the package ships nothing",
                              {"package": pkg}, expected="library payload present", actual="empty package",
                              tool=TOOL, reproduction=repro))
            continue
        # dh_makeshlibs names every library of the package explicitly (-e), plugin directories included; without it dpkg-gensymbols
        # would not see backends such as atril's, which the packaging's own symbols file lists
        libs = sorted(str(f.relative_to(src)) for f in payload.rglob("*.so*") if f.is_file() and not f.is_symlink() and elf.soname(f))
        cmd = ["dpkg-gensymbols", f"-p{pkg}", f"-P{payload}", f"-v{version}", f"-c{level or '1'}",
               *[f"-e{lib}" for lib in libs], f"-O{src / 'debian' / (pkg + '.symbols.generated')}"]
        p = subprocess.run(cmd, cwd=src, capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
        ev = {"package": pkg, "check_level": level or "1 (dpkg default; packaging sets none)", "diff": (p.stdout + p.stderr).strip()[-2500:]}
        if p.returncode == 0:
            out.append(Result("ABI-002", "PASS", target, f"{pkg}: symbols file matches the built library at check level {level or 1}",
                              ev, tool=TOOL, reproduction=" ".join(cmd)))
        else:
            out.append(Result("ABI-002", "FAIL", target, f"{pkg}: symbols file out of date at check level {level or 1}", ev,
                              expected="debian/%s.symbols reflects the library's exported symbols" % pkg,
                              actual=p.stderr.strip()[-400:] or f"rc={p.returncode}", tool=TOOL, reproduction=" ".join(cmd)))
    return out
