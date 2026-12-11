"""Shared isolated build engine (plan 6.1): one sbuild runner used for probes and production builds.

Backports are a *fallback for dependency resolution only*: a generic compiler/test failure never triggers one.
Environment hygiene: sbuild gets a minimal, explicit environment — no tokens, no signing keys, nothing inherited.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from debian.deb822 import Deb822

from .targets import Target

DEP_LINE = re.compile(r"(?:Depends|Build-Depends)?:?\s*(?P<what>[\w.+-]+(?: \([^)]*\))?) but (?P<why>[^\n]+)")


@dataclass
class BuildAttempt:
    target: str
    suite: str
    kind: str                          # built | dependency | build | infra
    rc: int
    fail_stage: str
    sbuild_status: str
    outdir: Path
    log: Path | None
    unmet: list[str] = field(default_factory=list)
    changes: Path | None = None
    buildinfo: Path | None = None
    debs: list[Path] = field(default_factory=list)
    export: Path | None = None
    command: list[str] = field(default_factory=list)
    failed_in_dh_missing: bool = False

    def to_dict(self) -> dict:
        return {"target": self.target, "suite": self.suite, "kind": self.kind, "rc": self.rc, "fail_stage": self.fail_stage,
                "sbuild_status": self.sbuild_status, "unmet": self.unmet, "log": str(self.log) if self.log else "",
                "debs": [p.name for p in self.debs], "command": self.command}


def clean_env() -> dict[str, str]:
    keep = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "USER", "LOGNAME", "TMPDIR") if k in os.environ}
    keep.setdefault("LANG", "C.UTF-8")
    return keep


def classify(log_text: str, rc: int, fail_stage: str, status: str) -> str:
    """Deterministic classification from sbuild's own summary fields (not from guessing at compiler output)."""
    if rc == 0 and status == "successful":
        return "built"
    if fail_stage in ("install-deps", "unpack"):
        return "dependency"
    if fail_stage in ("build", "post-build-commands", "check-space"):
        return "build"
    return "infra"          # apt-get-update, fetch-src, create-session, no summary at all, ...


def unmet_from_log(log_text: str) -> list[str]:
    """Why dependencies could not be installed, from apt's own report and dose's explanation (both appear in sbuild logs)."""
    seen, out = set(), []

    def add(x: str) -> None:
        x = " ".join(x.split())
        if x and x not in seen:
            seen.add(x)
            out.append(x)

    # apt: "<dummy> : Depends: pkg (op ver)[ but ...]" — the 'but ...' tail is absent for virtual/versioned-virtual packages
    for m in re.finditer(r"^\s*\S+ : (?:Pre-)?(?:Depends|Conflicts|Breaks): (.+)$", log_text, re.M):
        add(m.group(0).split(" : ", 1)[1])
    # dose (--bd-uninstallable-explainer): the leaf of the explanation
    for m in re.finditer(r"^\s*unsat-(?:dependency|conflict): (.+)$", log_text, re.M):
        add("unsatisfiable: " + m.group(1).split(" | ")[0])
    for m in re.finditer(r"^E: (Unable to locate package .+|Package build dependencies not satisfied.*)$", log_text, re.M):
        add(m.group(0))
    return out[:20]


def failed_in_dh_missing(log_text: str) -> bool:
    """True when the build died in debhelper's dh_missing: dh_install already ran, so debian/tmp is the complete pre-split tree."""
    return bool(re.search(r"^dh_missing: error: missing files, aborting", log_text, re.M)) or \
        bool(re.search(r"dh_missing: error: .*exists in debian/tmp but is not installed", log_text))


def _has_members(tar_path: Path) -> bool:
    """An absent debian/tmp yields an empty (or zero-byte) tar: that is 'no pre-split tree', not an empty one."""
    import tarfile
    if not tar_path.exists() or tar_path.stat().st_size == 0:
        return False
    try:
        with tarfile.open(tar_path) as t:
            return any(m.isfile() or m.issym() for m in t)
    except tarfile.TarError:
        return False


def run_sbuild(dsc: Path, target: Target, outdir: Path, arch: str = "amd64", extra_repositories: tuple[str, ...] = (),
               export_install_tree: Path | None = None, timeout: int = 3600, label: str | None = None,
               extra_packages: tuple[Path, ...] = (), menta_repo=None) -> BuildAttempt:
    outdir.mkdir(parents=True, exist_ok=True)
    # sbuild's unshare mode runs build-failed hooks in a mount namespace where /tmp is private: stage the export
    # under $HOME/.cache (visible in every hook) and move it next to the other outputs afterwards.
    staged = None
    if export_install_tree is not None:
        staged = Path.home() / ".cache" / "menta-ci" / "export" / f"{uuid.uuid4().hex}.tar"
        staged.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["sbuild", "--chroot-mode=unshare", "-d", target.suite, f"--arch={arch}", "--no-run-lintian",
           "--build-dir", str(outdir)]
    if target.build_dep_resolver:
        cmd += [f"--build-dep-resolver={target.build_dep_resolver}"]
    if target.resolve_alternatives:
        cmd += ["--resolve-alternatives"]
    for r in extra_repositories:
        cmd += ["--extra-repository", r]
    if menta_repo is not None:                       # Menta's own published channel (signed index; key installed into the chroot by sbuild)
        cmd += ["--extra-repository", menta_repo.sources_line, "--extra-repository-key", str(menta_repo.keyring)]
    for deb in extra_packages:                      # verified prerequisite builds: sbuild's own internal (trusted-by-construction) repository
        cmd += ["--extra-package", str(deb)]
    if staged is not None:
        # pre-split upstream install tree (debian/tmp), streamed out of the chroot before cleanup (probe builds)
        export_cmd = (f'%SBUILD_CHROOT_EXEC sh -c "tar -C %SBUILD_PKGBUILD_DIR/debian/tmp -cf - . 2>/dev/null || true" '
                      f'> {shlex.quote(str(staged))} || true')
        # on success, and also when the build died: whether a failure-time tree is *complete* is decided later (dh_missing only)
        cmd += ["--post-build-commands", export_cmd, "--post-build-failed-commands", export_cmd]
    cmd.append(str(dsc))
    p = subprocess.run(cmd, cwd=outdir, env=clean_env(), capture_output=True, text=True, timeout=timeout)
    if staged is not None and staged.exists():
        shutil.move(str(staged), str(export_install_tree))
    stem = dsc.name.rsplit(".dsc", 1)[0].rsplit("_", 1)
    build_logs = sorted(outdir.glob(f"{stem[0]}_*_{arch}.build"))
    log = build_logs[-1] if build_logs else None
    text = log.read_text(errors="replace") if log else p.stdout + p.stderr
    fs = re.search(r"^Fail-Stage: (\S+)", text, re.M)
    st = re.search(r"^Status: (\S+)", text, re.M)
    fail_stage, status = (fs.group(1) if fs else ""), (st.group(1) if st else "")
    kind = classify(text, p.returncode, fail_stage, status)
    usable = export_install_tree is not None and _has_members(export_install_tree) and \
        (kind == "built" or (kind == "build" and failed_in_dh_missing(text)))
    att = BuildAttempt(label or target.name, target.suite, kind, p.returncode, fail_stage, status, outdir, log, command=cmd,
                       export=export_install_tree if usable else None)
    att.failed_in_dh_missing = kind == "build" and failed_in_dh_missing(text)
    if kind == "dependency":
        att.unmet = unmet_from_log(text)
    if kind == "built":
        att.changes = next(iter(sorted(outdir.glob("*.changes"))), None)
        att.buildinfo = next(iter(sorted(outdir.glob("*.buildinfo"))), None)
        att.debs = sorted(outdir.glob("*.deb"))
    return att


@dataclass
class TargetOutcome:
    target: str                         # requested channel-level target (e.g. trixie)
    state: str                          # BUILT | FAIL | BLOCKED_DEPENDENCY | INFRA_ERROR
    attempts: list[BuildAttempt]
    used: BuildAttempt | None = None
    used_backports: bool = False
    reason: str = ""

    def to_dict(self) -> dict:
        return {"target": self.target, "state": self.state, "reason": self.reason, "used_backports": self.used_backports,
                "attempts": [a.to_dict() for a in self.attempts]}


def build_chain(dsc: Path, chain: list[Target], workdir: Path, arch: str = "amd64", export: bool = False,
                runner=run_sbuild, extra_packages: tuple[Path, ...] = (), menta_repo=None) -> TargetOutcome:
    """Try native first. Only a *dependency-resolution* failure advances to the next (backports) element."""
    attempts: list[BuildAttempt] = []
    for i, t in enumerate(chain):
        extra = (f"deb {t.mirror} {t.backports_suite} {' '.join(t.components)}",) if t.backports_suite else ()
        exp = (workdir / f"{t.name}-install-tree.tar") if export else None
        kw = {**({"extra_packages": extra_packages} if extra_packages else {}), **({"menta_repo": menta_repo} if menta_repo else {})}
        a = runner(dsc, t, workdir / t.name, arch, extra, exp, **kw)
        attempts.append(a)
        if a.kind == "built":
            return TargetOutcome(chain[0].name, "BUILT", attempts, a, used_backports=bool(t.backports_suite))
        if a.kind != "dependency":
            state = "INFRA_ERROR" if a.kind == "infra" else "FAIL"
            return TargetOutcome(chain[0].name, state, attempts, reason=f"{t.name}: {a.kind} failure (Fail-Stage: {a.fail_stage or 'none'}); "
                                 f"no backports fallback for non-dependency failures")
    return TargetOutcome(chain[0].name, "BLOCKED_DEPENDENCY", attempts,
                         reason="dependencies unsatisfiable in every permitted source: " + "; ".join(attempts[-1].unmet[:3]))


def fallback_chain(targets: dict[str, Target], name: str) -> list[Target]:
    """[native, its fallback...] for the channel-level target named `name` (generic: derived from policy data)."""
    chain = [targets[name]]
    while True:
        nxt = [t for t in targets.values() if t.fallback_of == chain[-1].name]
        if not nxt:
            return chain
        chain.append(nxt[0])


def resolve_chain(targets: dict[str, Target], name: str) -> list[Target]:
    """Accept a target name ('trixie-native') or a base ('trixie' -> its native target and fallbacks)."""
    if name in targets:
        return fallback_chain(targets, name)
    base = [t for t in targets.values() if t.base == name and not t.fallback_of]
    if not base:
        raise ValueError(f"unknown target {name!r}; known: {sorted(targets)} (or a base such as 'trixie')")
    return fallback_chain(targets, base[0].name)
