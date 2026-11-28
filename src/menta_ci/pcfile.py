"""Read a pkg-config .pc file directly: its own variables and its own Cflags/Libs, with ${var} expanded.

The checks only ever want what *this* module declares. Asking the host's pkg-config instead resolves the module's whole Requires graph, which fails
whenever the host lacks those -dev packages (a CI runner is not a build chroot), so the answer depended on the machine. Parsing the file does not."""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

_VAR = re.compile(r"^([A-Za-z_][\w.]*)\s*=\s*(.*)$")
_FIELD = re.compile(r"^([A-Za-z][\w.]*)\s*:\s*(.*)$")


@dataclass
class PcFile:
    variables: dict[str, str] = field(default_factory=dict)
    fields: dict[str, str] = field(default_factory=dict)

    def expand(self, text: str, depth: int = 0) -> str:
        if depth > 10:
            return text
        return re.sub(r"\$\{([^}]+)\}", lambda m: self.expand(self.variables.get(m.group(1), m.group(0)), depth + 1), text)

    def flags(self, name: str) -> list[str]:
        try:
            return shlex.split(self.expand(self.fields.get(name, "")))
        except ValueError:
            return self.expand(self.fields.get(name, "")).split()

    def expanded_variables(self) -> dict[str, str]:
        return {k: self.expand(v) for k, v in self.variables.items()}


def parse(path: Path, root: Path | None = None) -> PcFile:
    pc = PcFile()
    here = path.parent
    pc.variables["pcfiledir"] = "/" + here.relative_to(root).as_posix() if root is not None else str(here)
    for raw in path.read_text(errors="replace").replace("\\\n", " ").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = _VAR.match(line)
        if m and (":" not in line.split("=", 1)[0]):
            pc.variables[m.group(1)] = m.group(2).strip()
            continue
        m = _FIELD.match(line)
        if m:
            pc.fields[m.group(1)] = m.group(2).strip()
    return pc
