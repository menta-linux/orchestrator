"""PKG-002/003/005/007/008: library, pkg-config, output, transition and new-interface rules. Name-agnostic."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from ..debian import SourceControl, applies_to_arch, relation_names
from ..detectors import elf, protocol, sharedlib
from ..ownership import Ownership
from ..results import Result

TOOL = "menta-ci interface_rules; readelf; pkg-config (pkgconf)"


def _norm(s: str) -> str:
    """Library package/soname comparison key: lower-case alnum only, ABI/t64 decorations removed."""
    s = s.lower().removesuffix("t64")
    return re.sub(r"[^a-z0-9]", "", s)


def soname_matches_package(soname: str, pkg: str) -> bool:
    """Debian library naming: libfoo.so.1 -> libfoo1 ; libfoo-2.so.17 -> libfoo-2-17 (t64 variants allowed)."""
    m = re.match(r"^(lib.+?)\.so\.(.+)$", soname)
    if not m:
        return False
    base, ver = m.groups()
    return _norm(pkg) in {_norm(base + ver), _norm(base + "-" + ver)} or _norm(pkg) == _norm(base + ver.replace(".", ""))


def pkg002_libraries(staging: Path, own: Ownership, ctl: SourceControl, target: str, repro: str) -> list[Result]:
    libs = sharedlib.libs(staging)
    if not libs:
        return [Result("PKG-002", "NOT_APPLICABLE", target, "no ELF object with a SONAME in the installed tree", {},
                       tool=TOOL, reproduction=repro)]
    out: list[Result] = []
    for lib in libs:
        ev = {"soname": lib.soname, "file": lib.path, "names": list(lib.names)}
        if not lib.public:
            if "/lib/" in lib.path:   # a subdirectory of a system library directory: private plugin by location
                out.append(Result("PKG-002", "INFO", target, f"{lib.soname} classified private (plugin subdirectory)", ev,
                                  tool=TOOL, reproduction=repro))
            else:
                out.append(Result("PKG-002", "REVIEW", target, f"{lib.soname}: public/private classification unknown", ev,
                                  expected="public libraries in a system library directory; private plugins in a subdirectory of one",
                                  actual=lib.path, tool=TOOL, reproduction=repro))
            continue
        rt = sorted({q for n in lib.names if not n.endswith(".so") for q in own.owners.get(n, ())})
        dev = sorted({q for n in lib.names if n.endswith(".so") for q in own.owners.get(n, ())})
        problems, reviews = [], []
        if len(rt) != 1:
            problems.append(f"runtime object owned by {rt or 'no package'}")
        for d in dev:
            if d in rt:
                reviews.append(f"{d} ships both the runtime object and the unversioned .so linker name")
            elif rt and not (relation_names(next(b for b in ctl.binaries if b.name == d).depends) & set(rt)):
                problems.append(f"development package {d} ships the linker name but does not Depend on runtime package {rt[0]}")
        if rt and not soname_matches_package(lib.soname, rt[0]):
            reviews.append(f"package name {rt[0]} does not follow SONAME-derived naming for {lib.soname}")
        ev.update(runtime_owner=rt, dev_owner=dev, problems=problems + reviews)
        if problems:
            out.append(Result("PKG-002", "FAIL", target, f"{lib.soname}: runtime/development package relationship violated", ev,
                              expected="runtime package owns the versioned object; -dev owns lib*.so and depends on the runtime package",
                              actual="; ".join(problems), tool=TOOL, reproduction=repro))
        elif reviews:
            out.append(Result("PKG-002", "REVIEW", target, f"{lib.soname}: library packaging needs maintainer classification", ev,
                              expected="SONAME-derived runtime package name, linker name in a separate -dev package",
                              actual="; ".join(reviews), tool=TOOL, reproduction=repro))
        else:
            out.append(Result("PKG-002", "PASS", target, f"{lib.soname}: runtime {rt[0]}, development {dev or 'n/a'}", ev,
                              tool=TOOL, reproduction=repro))
    return out


def _pcdirs(staging: Path) -> list[Path]:
    return protocol._pc_dirs(staging)


_ROOT_ONLY_DEPTH: list[str] = []


def _root_only_depth() -> str:
    """pkgconf 1.x counts the traversal depth one higher than 2.x: 'the module itself, none of its Requires' is 2 there, 1 here."""
    if not _ROOT_ONLY_DEPTH:
        v = subprocess.run(["pkg-config", "--version"], capture_output=True, text=True).stdout.strip()
        _ROOT_ONLY_DEPTH.append("2" if v.startswith("1.") else "1")
    return _ROOT_ONLY_DEPTH[0]


def _pk(env: dict, *args: str) -> subprocess.CompletedProcess:
    args = tuple(f"--maximum-traverse-depth={_root_only_depth()}" if a == "--maximum-traverse-depth=1" else a for a in args)
    return subprocess.run(["pkg-config", *args], env=env, capture_output=True, text=True)


def pkg003_pkgconfig(staging: Path, own: Ownership, ctl: SourceControl, target: str, repro: str) -> list[Result]:
    pcdirs = _pcdirs(staging)
    if not pcdirs:
        return [Result("PKG-003", "NOT_APPLICABLE", target, "no pkg-config metadata in the installed tree", {},
                       tool=TOOL, reproduction=repro)]
    env = {**os.environ, "PKG_CONFIG_PATH": os.pathsep.join(map(str, pcdirs))}
    out: list[Result] = []
    for d in pcdirs:
        for pc in sorted(d.glob("*.pc")):
            mod, rel = pc.stem, pc.relative_to(staging).as_posix()
            owners = sorted(own.owners.get(rel, ()))
            cf = _pk(env, "--cflags-only-I", "--maximum-traverse-depth=1", mod)
            lf = _pk(env, "--libs", "--maximum-traverse-depth=1", mod)
            if cf.returncode or lf.returncode:
                out.append(Result("PKG-003", "REVIEW", target, f"{mod}: pkg-config could not evaluate the module",
                                  {"module": mod, "stderr": (cf.stderr + lf.stderr).strip()[-400:]},
                                  expected="module resolves in the isolated search root",
                                  actual=(cf.stderr + lf.stderr).strip()[-200:], tool=TOOL, reproduction=repro))
                continue
            idirs = [t[2:] for t in cf.stdout.split() if t.startswith("-I")]
            ldirs = [t[2:] for t in lf.stdout.split() if t.startswith("-L")]
            lnames = [t[2:] for t in lf.stdout.split() if t.startswith("-l")]
            problems, ev = [], {"module": mod, "pc": rel, "pc_owner": owners, "include_dirs": idirs, "libs": lnames}
            pc_deps = set()
            for o in owners:
                pc_deps |= relation_names(next((b.depends for b in ctl.binaries if b.name == o), ""))
            for i in idirs:
                di = staging / i.lstrip("/")
                if not di.is_dir():
                    if i.lstrip("/") and not i.startswith(("/usr/include", "/usr/lib")):  # outside tree: environment's
                        continue
                    problems.append(f"-I{i} does not exist in the install tree")
                    continue
                hdr_owners = sorted({q for f in di.rglob("*") if f.is_file() for q in own.owners.get(f.relative_to(staging).as_posix(), ())})
                if hdr_owners and not (set(owners) & set(hdr_owners)) and not (pc_deps & set(hdr_owners)):
                    problems.append(f"headers in {i} owned by {hdr_owners}, module file owned by {owners} "
                                    f"which neither includes them nor depends on them")
            for ln in lnames:
                cands = [staging / ld.lstrip("/") / f"lib{ln}.so" for ld in ldirs] + \
                        [p for p in staging.glob(f"usr/lib/**/lib{ln}.so")]
                if any(c.exists() or c.is_symlink() for c in cands):
                    continue
                if any(Path("/").joinpath(ld.lstrip("/"), f"lib{ln}.so").exists() for ld in ldirs + ["/usr/lib", "/usr/lib/x86_64-linux-gnu"]):
                    continue  # provided by the build environment (another package)
                problems.append(f"-l{ln}: lib{ln}.so is neither installed by this source nor in the build environment")
            if problems:
                out.append(Result("PKG-003", "FAIL", target, f"{mod}: broken public interface metadata", {**ev, "problems": problems},
                                  expected="every path the module references exists and is owned consistently with the module file",
                                  actual="; ".join(problems), tool=TOOL, reproduction=repro))
            else:
                out.append(Result("PKG-003", "PASS", target, f"{mod}: interface metadata consistent", ev, tool=TOOL, reproduction=repro))
    return out


def pkg005_outputs(own: Ownership, staging: Path, ctl: SourceControl, arch: str, target: str, repro: str) -> list[Result]:
    out: list[Result] = []
    for b in ctl.binaries:
        if not applies_to_arch(b.architecture, arch):
            out.append(Result("PKG-005", "NOT_APPLICABLE", target,
                              f"{b.name}: Architecture '{b.architecture}' does not apply to {arch}", {}, tool=TOOL, reproduction=repro))
            continue
        files = own.files_of(b.name)
        meta = bool(relation_names(b.depends)) and not files
        elf_files = [f for f in files if (staging / f).is_file() and not (staging / f).is_symlink() and elf.is_elf(staging / f)]
        if not files and not meta:
            out.append(Result("PKG-005", "FAIL", target, f"{b.name}: required output package would be empty", {"package": b.name},
                              expected="each applicable binary package ships files or is a dependency-only metapackage",
                              actual="no files and no dependencies", tool=TOOL, reproduction=repro))
        elif b.architecture == "all" and elf_files:
            out.append(Result("PKG-005", "FAIL", target, f"{b.name}: Architecture: all but ships ELF objects",
                              {"package": b.name, "elf": elf_files[:10]}, expected="architecture-independent payload only",
                              actual=f"{len(elf_files)} ELF object(s)", tool=TOOL, reproduction=repro))
        else:
            out.append(Result("PKG-005", "PASS", target, f"{b.name}: {len(files)} file(s)" + (" (metapackage)" if meta else ""),
                              {"package": b.name}, tool=TOOL, reproduction=repro))
    return out


def pkg007_transitions(base: Ownership, cand: Ownership, base_ctl: SourceControl, ctl: SourceControl,
                       target: str, repro: str) -> list[Result]:
    moves: dict[tuple[str, str], list[str]] = {}
    for path, old in base.owners.items():
        new = cand.owners.get(path)
        if new and not (new & old):
            for o in old:
                for n in new:
                    moves.setdefault((o, n), []).append(path)
    if not moves:
        return [Result("PKG-007", "PASS", target, "no file changed owning package between baseline and candidate", {},
                       tool=TOOL, reproduction=repro)]
    out: list[Result] = []
    for (o, n), paths in sorted(moves.items()):
        nb = next((b for b in ctl.binaries if b.name == n), None)
        ev = {"from": o, "to": n, "files": sorted(paths)[:20], "count": len(paths)}
        rep = relation_names(nb.replaces) if nb else set()
        brk = relation_names(nb.breaks) | relation_names(nb.conflicts) if nb else set()
        if o not in rep:
            out.append(Result("PKG-007", "FAIL", target, f"{len(paths)} file(s) moved {o} -> {n} without Replaces: {o}", ev,
                              expected=f"{n} declares Replaces: {o} (<< version)", actual=f"Replaces={sorted(rep)}",
                              tool=TOOL, reproduction=repro))
        elif o not in brk:
            out.append(Result("PKG-007", "REVIEW", target, f"{len(paths)} file(s) moved {o} -> {n}: Replaces present, Breaks/Conflicts missing", ev,
                              expected=f"{n} declares Breaks: {o} (<< version) alongside Replaces", actual=f"Breaks={sorted(brk)}",
                              tool=TOOL, reproduction=repro))
        else:
            out.append(Result("PKG-007", "PASS", target, f"{len(paths)} file(s) moved {o} -> {n} with Replaces and Breaks", ev,
                              tool=TOOL, reproduction=repro))
    return out


def pkg008_new_interfaces(base_staging: Path, base: Ownership, staging: Path, own: Ownership, claimed_modules: set[str],
                          target: str, repro: str) -> list[Result]:
    def mods(root: Path, o: Ownership):
        return {pc.stem: sorted(o.owners.get(pc.relative_to(root).as_posix(), ())) for d in _pcdirs(root) for pc in d.glob("*.pc")}
    bm, cm = mods(base_staging, base), mods(staging, own)
    base_pc_owners = {p for v in bm.values() for p in v}
    out = []
    for m in sorted(set(cm) - set(bm)):
        if m in claimed_modules:
            continue
        new_owner = [o for o in cm[m] if o not in base_pc_owners]
        if new_owner:
            out.append(Result("PKG-008", "REVIEW", target, f"new public interface '{m}' landed in package(s) {new_owner} that shipped no pkg-config module before",
                              {"module": m, "owners": cm[m]},
                              expected="new interface owned by a package already classified for that kind of interface, or classified by the maintainer",
                              actual=f"owners {cm[m]} are new interface owners", tool=TOOL, reproduction=repro))
    if not out:
        out.append(Result("PKG-008", "PASS", target, "no unclassified new public interface "
                          f"({len(set(cm) - set(bm))} new module(s), all in packages that already own interfaces or claimed by a rule)",
                          {}, tool=TOOL, reproduction=repro))
    return out
