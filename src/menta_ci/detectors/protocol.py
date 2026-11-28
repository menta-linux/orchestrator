"""Independently consumable Wayland-protocol component detector (rule PKG-004).

Generic by construction: no module/file names. A component is a pkg-config module with an architecture-
independent location (<root>/share/pkgconfig) one of whose *actual variables* (queried with pkg-config
itself) names a directory inside the install tree holding XML files whose root element is <protocol>.
"""
from __future__ import annotations

import os
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ProtocolComponent:
    module: str
    pc_file: str            # staging-relative
    data_dir: str           # staging-relative
    xml_files: tuple[str, ...]
    invalid_xml: tuple[str, ...]

    @property
    def paths(self) -> tuple[str, ...]:
        return (self.pc_file, *self.xml_files)


def _is_protocol_xml(path: Path) -> bool | None:
    """True/False for parseable files, None when XML is malformed."""
    try:
        return ET.parse(path).getroot().tag == "protocol"
    except ET.ParseError:
        return None


def _pc_dirs(root: Path) -> list[Path]:
    return [d for d in sorted(root.glob("usr/**/pkgconfig")) if d.is_dir()]


def detect(root: Path) -> list[ProtocolComponent]:
    pcdirs = _pc_dirs(root)
    if not pcdirs:
        return []
    env = {**os.environ, "PKG_CONFIG_LIBDIR": os.pathsep.join(map(str, pcdirs)), "PKG_CONFIG_PATH": ""}
    found: list[ProtocolComponent] = []
    for pcdir in pcdirs:
        # architecture-independent .pc files only: <prefix>/share/pkgconfig
        if pcdir.relative_to(root).parts[-3:-1] != ("usr", "share"):
            continue
        for pc in sorted(pcdir.glob("*.pc")):
            module = pc.stem
            pv = subprocess.run(["pkg-config", "--print-variables", module], env=env, capture_output=True, text=True)
            if pv.returncode != 0:
                continue
            for var in sorted(pv.stdout.split()):
                val = subprocess.run(["pkg-config", "--variable", var, module], env=env,
                                     capture_output=True, text=True).stdout.strip()
                if not val.startswith("/"):
                    continue
                d = root / val.lstrip("/")
                if not d.is_dir():
                    continue
                xmls = sorted(d.glob("*.xml"))
                kinds = {x: _is_protocol_xml(x) for x in xmls}
                good = tuple(x.relative_to(root).as_posix() for x, k in kinds.items() if k)
                if good:
                    bad = tuple(x.relative_to(root).as_posix() for x, k in kinds.items() if k is None)
                    found.append(ProtocolComponent(module, pc.relative_to(root).as_posix(),
                                                   d.relative_to(root).as_posix(), good, bad))
                    break
    return found
