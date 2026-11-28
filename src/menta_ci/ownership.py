"""Package ownership from Debian's real machinery (plan 5.1): dh_install + dh_missing.

The packaging's debian/ directory is copied into an isolated work tree, the pre-split upstream install
tree is placed at debian/tmp, explicit rules hooks are replayed, and dh_install/dh_missing run for real.
Globs, substitutions and *.install conditionals are therefore evaluated by debhelper, not by us.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

# hooks that run between dh_auto_install and dh_install in a standard dh sequence
_REPLAY_HOOKS = ("execute_after_dh_auto_install", "execute_before_dh_install")
# overrides we cannot replay faithfully -> REVIEW, never a fabricated result
_UNREPLAYABLE = ("override_dh_auto_install", "override_dh_install")


class OwnershipError(Exception):
    """Pre-split inventory could not be established reliably (-> REVIEW / INFRA_ERROR)."""


@dataclass
class Ownership:
    owners: dict[str, set[str]] = field(default_factory=dict)  # staging-relative path -> binary packages
    missing: list[str] = field(default_factory=list)            # in debian/tmp, installed nowhere (dh_missing)
    dh_missing_rc: int = 0
    dh_missing_output: str = ""
    replayed_hooks: list[str] = field(default_factory=list)
    uncertain: list[str] = field(default_factory=list)   # files a custom install step moved and whose owner cannot be told apart
    root: Path | None = None            # work tree (<work>/src) holding debian/<pkg>/ payloads
    staging: Path | None = None

    def files_of(self, pkg: str) -> list[str]:
        return sorted(p for p, o in self.owners.items() if pkg in o)


def _explicit_targets(rules: Path, cwd: Path) -> set[str]:
    """Targets explicitly defined in debian/rules, taken from make's own database."""
    out = subprocess.run(["make", "-f", str(rules), "-pn", "--no-builtin-rules", "__menta_none__"],
                         cwd=cwd, capture_output=True, text=True).stdout
    return {m.group(1) for m in re.finditer(r"^([A-Za-z0-9_.-]+):(?!=)", out, re.M)}


def compute_ownership(debian_dir: Path, staging: Path, work: Path, hooks_applied: bool = False) -> Ownership:
    """hooks_applied=True: `staging` is debian/tmp captured from a real build *after* the rules hooks ran (probe builds)."""
    src = work / "src"
    if src.exists():
        shutil.rmtree(src)
    (src).mkdir(parents=True)
    shutil.copytree(debian_dir, src / "debian", symlinks=True,
                    ignore=shutil.ignore_patterns("patches", "source"))
    shutil.copytree(staging, src / "debian" / "tmp", symlinks=True)
    result = Ownership(root=src, staging=staging)

    rules = src / "debian" / "rules"
    if rules.exists():
        targets = _explicit_targets(rules, src)
        bad = sorted(t for t in _UNREPLAYABLE if t in targets and not (hooks_applied and t == "override_dh_auto_install"))
        if bad:
            raise OwnershipError(f"debian/rules overrides {bad}: pre-split install tree cannot be replayed reliably")
        for hook in (() if hooks_applied else _REPLAY_HOOKS):
            if hook in targets:
                p = subprocess.run(["make", "-f", "debian/rules", hook], cwd=src, capture_output=True, text=True)
                if p.returncode != 0:
                    raise OwnershipError(f"rules hook {hook} failed: {p.stderr.strip()[-400:]}")
                result.replayed_hooks.append(hook)

    env = {**os.environ, "LC_ALL": "C"}
    p = subprocess.run(["dh_install"], cwd=src, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise OwnershipError(f"dh_install failed (packaging references paths the build does not install?): "
                             f"{(p.stderr or p.stdout).strip()[-600:]}")
    m = subprocess.run(["dh_missing", "--fail-missing"], cwd=src, capture_output=True, text=True, env=env)
    result.dh_missing_rc = m.returncode
    result.dh_missing_output = (m.stdout + m.stderr).strip()
    if m.returncode != 0:
        result.missing = sorted(set(re.findall(
            r"(?:warning|error): (\S+) exists in debian/tmp but is not installed", result.dh_missing_output)))
    debian = src / "debian"
    tmp = debian / "tmp"
    pkgs = {d.name for d in debian.iterdir() if d.is_dir() and d.name not in ("tmp", "source", ".debhelper")
            and not d.name.startswith(".")}
    for pkg in sorted(pkgs):
        root = debian / pkg
        for p in sorted(root.rglob("*")):
            if p.is_dir() and not p.is_symlink():
                continue
            result.owners.setdefault(p.relative_to(root).as_posix(), set()).add(pkg)
    # sanity: anything in tmp neither owned nor reported missing means our parse of dh_missing is incomplete
    if m.returncode != 0 and not result.missing:
        raise OwnershipError(f"dh_missing failed but its output could not be parsed: {result.dh_missing_output[-400:]}")
    return result


def ownership_from_debs(debian_dir: Path, staging: Path, debs: list[Path], work: Path) -> Ownership:
    """Ownership taken from what the *real build* shipped, for packages whose dh_install cannot be replayed (override_dh_install).

    Ground truth: a path is owned by every .deb whose payload contains it (dh_compress renames *.1 to *.1.gz, so names are compared
    uncompressed). A file of the upstream install tree (`staging`) that no .deb ships and that debian/not-installed does not exclude is
    'missing', exactly what dh_missing would report."""
    import fnmatch
    import subprocess
    owners: dict[str, set[str]] = {}
    shipped: set[str] = set()
    src = work / "src"                                           # same layout compute_ownership builds: debian/ plus debian/<pkg>/ payloads
    if src.exists():
        shutil.rmtree(src)
    src.mkdir(parents=True)
    shutil.copytree(debian_dir, src / "debian", symlinks=True, ignore=shutil.ignore_patterns("patches", "source"))
    for d in debs:
        pkg = subprocess.run(["dpkg-deb", "-f", str(d), "Package"], capture_output=True, text=True, check=True).stdout.strip()
        subprocess.run(["dpkg-deb", "-x", str(d), str(src / "debian" / pkg)], check=True, capture_output=True)
        out = subprocess.run(["dpkg-deb", "-c", str(d)], capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            if line[0] not in "-lh":
                continue
            path = line.split(None, 5)[-1].split(" -> ")[0].removeprefix("./")
            owners.setdefault(path, set()).add(pkg)
            shipped.add(path.removesuffix(".gz"))
    excluded = []
    ni = debian_dir / "not-installed"
    if ni.exists():
        excluded = [l.strip().removeprefix("debian/tmp/").lstrip("/") for l in ni.read_text().splitlines() if l.strip() and not l.startswith("#")]
    by_base: dict[str, set[str]] = {}
    for path in owners:
        by_base.setdefault(path.rsplit("/", 1)[-1].removesuffix(".gz"), set()).add(path)
    missing, uncertain = [], []
    for f in sorted(p for p in staging.rglob("*") if p.is_file() or p.is_symlink()):
        rel = f.relative_to(staging).as_posix()
        if rel.removesuffix(".gz") in shipped or any(fnmatch.fnmatch(rel, e) or rel.startswith(e.rstrip("/") + "/") for e in excluded):
            continue
        # not shipped at the same path: a custom install step may have moved it. Accept a *unique* same-named payload file; anything
        # else is reported as uncertain (REVIEW) rather than guessed.
        cands = by_base.get(rel.rsplit("/", 1)[-1].removesuffix(".gz"), set())
        owner_sets = {frozenset(owners[c]) for c in cands}
        if len(cands) == 1:
            owners[rel] = set(owners[next(iter(cands))])
        elif cands and len(owner_sets) == 1:
            owners[rel] = set(next(iter(owner_sets)))
        elif cands:
            uncertain.append(rel)
        else:
            missing.append(rel)
    res = Ownership(owners=owners, missing=missing, staging=staging, root=src, uncertain=uncertain)
    res.dh_missing_rc = 1 if missing else 0
    res.dh_missing_output = "derived from the built packages (debian/rules overrides dh_install, which cannot be replayed)"
    return res
