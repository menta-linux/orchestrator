"""Public shared-library detection (SONAME) and ELF debug-info presence."""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import elf

_LIBDIR = re.compile(r"^(?:usr/)?lib(?:/[^/]+-linux-[^/]+)?$")  # lib, usr/lib, usr/lib/<multiarch>


@dataclass(frozen=True)
class SharedLib:
    path: str          # staging-relative path of the real file
    soname: str
    public: bool       # directly in a system library directory (not a private plugin subdir)
    names: tuple[str, ...]  # every staging-relative path (file + symlinks) resolving to it


def libs(root: Path) -> list[SharedLib]:
    out = []
    for rel in elf.elf_files(root):
        so = elf.soname(root / rel)
        if not so:
            continue
        parent = str(Path(rel).parent)
        links = sorted(p.relative_to(root).as_posix() for p in Path(root / parent).iterdir()
                       if p.is_symlink() and p.resolve() == (root / rel).resolve()) if (root / parent).is_dir() else []
        # a SONAME without a version (libfoo.so) names a loadable module (a plugin or in-process applet), not a linkable library with an ABI
        out.append(SharedLib(rel, so, bool(_LIBDIR.match(parent)) and bool(re.search(r"\.so\.\d", so)), (rel, *links)))
    return out


def has_debug_info(path: Path) -> bool:
    p = subprocess.run(["readelf", "-S", str(path)], capture_output=True, text=True)
    return ".debug_info" in p.stdout


def dev_symlink(root: Path, lib: SharedLib) -> list[str]:
    """Unversioned linker names (lib<x>.so) pointing at the library."""
    return [n for n in lib.names if n.endswith(".so")]
