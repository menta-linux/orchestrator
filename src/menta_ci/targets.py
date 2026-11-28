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


def load_targets(policy_dir: Path = DEFAULT_POLICY) -> dict[str, Target]:
    doc = tomllib.loads((policy_dir / "targets.toml").read_text())
    if doc.get("schema_version") != 1:
        raise ValueError("unsupported targets.toml schema_version")
    d = doc["defaults"]
    out = {}
    for name, t in doc["targets"].items():
        out[name] = Target(
            name=name, suite=t["suite"], base=t["base"], channel=t["channel"], archive_suites=tuple(t["archive_suites"]),
            security_suites=tuple(t.get("security_suites", ())), version_suffix=t["version_suffix"], distribution=t["distribution"],
            backports_suite=t.get("backports_suite", ""), fallback_of=t.get("fallback_of", ""),
            build_dep_resolver=t.get("build_dep_resolver", ""),
            mirror=d["mirror"], security_mirror=d["security_mirror"], keyring=d["keyring"],
            architectures=tuple(d["architectures"]), components=tuple(d["components"]), sid_like_suites=tuple(d["sid_like_suites"]))
    for t in out.values():
        if t.base != "sid" and set(t.permitted_suites) & set(t.sid_like_suites):
            raise ValueError(f"target {t.name} permits a Sid-like suite")
        if t.fallback_of and t.fallback_of not in out:
            raise ValueError(f"{t.name}: unknown fallback_of {t.fallback_of}")
    return out
