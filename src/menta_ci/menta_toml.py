"""debian/menta-ci.toml: optional package-local metadata (plan 4.2). The orchestrator only validates and obeys it."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

import jsonschema

from .results import load_schema


@dataclass(frozen=True)
class PackageConfig:
    enabled: bool = True
    release_policy: str = "releases"
    snapshot_reason: str = ""
    upstream_url: str = ""
    targets: tuple[str, ...] = ()                      # empty = every target
    forbid_backports: frozenset[str] = frozenset()
    approved_backports: frozenset[str] = frozenset()
    max_backports: int | None = None

    def applies_to(self, base: str, name: str) -> bool:
        return not self.targets or base in self.targets or name in self.targets


class ConfigError(Exception):
    pass


def parse(text: str) -> PackageConfig:
    try:
        doc = tomllib.loads(text)
        jsonschema.validate(doc, load_schema("menta-ci.schema.json"))
    except (tomllib.TOMLDecodeError, jsonschema.ValidationError) as e:
        raise ConfigError(str(e).splitlines()[0]) from e
    if doc.get("release_policy") == "snapshot" and not doc.get("snapshot_reason"):
        raise ConfigError("release_policy = 'snapshot' requires a snapshot_reason (no implicit HEAD builds)")
    d = doc.get("dependencies", {})
    return PackageConfig(doc.get("enabled", True), doc.get("release_policy", "releases"), doc.get("snapshot_reason", ""),
                         doc.get("upstream_url", ""), tuple(doc.get("targets", ())), frozenset(d.get("forbid_backports", ())),
                         frozenset(d.get("approved_backports", ())), d.get("max_backports"))


def load(debian_dir: Path) -> PackageConfig:
    f = debian_dir / "menta-ci.toml"
    return parse(f.read_text()) if f.exists() else PackageConfig()
