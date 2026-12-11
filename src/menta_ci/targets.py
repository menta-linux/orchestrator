"""Target policy loader (policy/targets.toml). Targets are data, not code."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policy"


@dataclass(frozen=True)
class Target:
    name: str
    suite: str
    base: str
    channel: str
    archive_suites: tuple[str, ...]
    security_suites: tuple[str, ...]
    version_suffix: str
    distribution: str
    backports_suite: str = ""
    fallback_of: str = ""
    build_dep_resolver: str = ""
    max_debhelper_compat: int = 0         # 0 = no cap; a distribution with an older debhelper builds a capped *copy* of debian/control
    resolve_alternatives: bool = False     # consider every `a | b` build dependency, not only the first (a derivative may lack the first)
    mirror: str = ""
    security_mirror: str = ""
    keyring: str = ""
    architectures: tuple[str, ...] = ("amd64",)
    components: tuple[str, ...] = ("main",)
    sid_like_suites: tuple[str, ...] = ()

    @property
    def permitted_suites(self) -> tuple[str, ...]:
        return (*self.archive_suites, *self.security_suites, *((self.backports_suite,) if self.backports_suite else ()))

    @property
    def forbidden_suites(self) -> tuple[str, ...]:
        """Sid-like suites are forbidden for every Stable-base target."""
        return self.sid_like_suites if self.base != "sid" else ()

    def mirror_for(self, suite: str) -> str:
        return self.security_mirror if suite in self.security_suites else self.mirror


def overlays(policy_dir: Path) -> list[Path]:
    """Directories `<policy>-<base>` next to the policy directory: additional distributions, each with its own digest."""
    return sorted(d for d in policy_dir.parent.glob(f"{policy_dir.name}-*") if d.is_dir())


def _read_targets(directory: Path) -> dict[str, Target]:
    doc = tomllib.loads((directory / "targets.toml").read_text())
    if doc.get("schema_version") != 1:
        raise ValueError("unsupported targets.toml schema_version")
    d = doc["defaults"]
    keyring = d["keyring"] if d["keyring"].startswith("/") else str((directory / d["keyring"]).resolve())
    out = {}
    for name, t in doc["targets"].items():
        out[name] = Target(
            name=name, suite=t["suite"], base=t["base"], channel=t["channel"], archive_suites=tuple(t["archive_suites"]),
            security_suites=tuple(t.get("security_suites", ())), version_suffix=t["version_suffix"], distribution=t["distribution"],
            backports_suite=t.get("backports_suite", ""), fallback_of=t.get("fallback_of", ""),
            build_dep_resolver=t.get("build_dep_resolver", ""), resolve_alternatives=t.get("resolve_alternatives", False),
            max_debhelper_compat=t.get("max_debhelper_compat", 0),
            mirror=d["mirror"], security_mirror=d["security_mirror"], keyring=keyring,
            architectures=tuple(d["architectures"]), components=tuple(d["components"]), sid_like_suites=tuple(d["sid_like_suites"]))
    return out


def load_targets(policy_dir: Path = DEFAULT_POLICY) -> dict[str, Target]:
    out = _read_targets(policy_dir)
    for directory in overlays(policy_dir):
        extra = _read_targets(directory)
        if set(extra) & set(out):
            raise ValueError(f"{directory.name} redefines target(s) {sorted(set(extra) & set(out))}")
        out.update(extra)
    for t in out.values():
        if t.base != "sid" and set(t.permitted_suites) & set(t.sid_like_suites):
            raise ValueError(f"target {t.name} permits a Sid-like suite")
        if t.fallback_of and t.fallback_of not in out:
            raise ValueError(f"{t.name}: unknown fallback_of {t.fallback_of}")
    return out
