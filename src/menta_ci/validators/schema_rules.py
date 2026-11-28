"""SCH-001: GSettings schemas compile strictly and change compatibly (semantic comparison via GIO)."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from ..results import Result

TOOL = "glib-compile-schemas --strict; Gio.SettingsSchemaSource"
SCHEMA_DIR = "usr/share/glib-2.0/schemas"


def _compile(root: Path, work: Path) -> tuple[bool, str, Path]:
    src = root / SCHEMA_DIR
    dst = work / "schemas"
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    for f in src.glob("*"):
        if f.suffix in (".xml", ".override") or f.name.endswith(".gschema.override"):
            shutil.copy(f, dst)
    p = subprocess.run(["glib-compile-schemas", "--strict", str(dst)], capture_output=True, text=True)
    return p.returncode == 0, (p.stdout + p.stderr).strip(), dst


def enumerate_schemas(compiled: Path) -> dict:
    """{schema_id: {path, keys: {name: {type, default, range}}}} — formatting/order/descriptions are ignored by construction."""
    import gi
    gi.require_version("Gio", "2.0")
    from gi.repository import Gio
    src = Gio.SettingsSchemaSource.new_from_directory(str(compiled), None, False)
    ids = sorted(set(sum((list(x) for x in src.list_schemas(False)), [])))
    out = {}
    for sid in ids:
        sch = src.lookup(sid, False)
        keys = {}
        for k in sorted(sch.list_keys()):
            key = sch.get_key(k)
            kind, val = key.get_range().unpack()
            keys[k] = {"type": key.get_value_type().dup_string(), "default": key.get_default_value().print_(True),
                       "range": [kind, sorted(val) if kind in ("enum", "flags") else list(val) if kind == "range" else []]}
        out[sid] = {"path": sch.get_path(), "keys": keys}
    return out


def _narrowed(old: dict, new: dict) -> str | None:
    """Non-empty when the set of allowed values shrank."""
    ok, ov = old["range"]
    nk, nv = new["range"]
    if ok != nk:
        return f"range kind {ok} -> {nk}"
    if ok in ("enum", "flags"):
        gone = sorted(set(ov) - set(nv))
        return f"allowed values removed: {gone}" if gone else None
    if ok == "range" and (nv[0] > ov[0] or nv[1] < ov[1]):
        return f"range narrowed {ov} -> {nv}"
    return None


def sch001(base_root: Path | None, root: Path, target: str, repro: str) -> list[Result]:
    if not (root / SCHEMA_DIR).is_dir():
        return [Result("SCH-001", "NOT_APPLICABLE", target, "candidate installs no GSettings schemas", {}, tool=TOOL, reproduction=repro)]
    with tempfile.TemporaryDirectory(prefix="menta-sch-") as td:
        w = Path(td)
        ok, msg, cdir = _compile(root, w / "c")
        if not ok:
            return [Result("SCH-001", "FAIL", target, "candidate schemas/overrides fail strict compilation", {"output": msg[:2000]},
                           expected="glib-compile-schemas --strict succeeds", actual=msg[:300], tool=TOOL, reproduction=repro)]
        cand = enumerate_schemas(cdir)
        if base_root is None or not (base_root / SCHEMA_DIR).is_dir():
            return [Result("SCH-001", "PASS", target, f"{len(cand)} schema(s) compile strictly (no baseline to compare)", {}, tool=TOOL, reproduction=repro)]
        bok, bmsg, bdir = _compile(base_root, w / "b")
        if not bok:
            return [Result("SCH-001", "INFRA_ERROR", target, "baseline schemas do not compile; cannot compare", {"output": bmsg[:1000]},
                           expected="valid baseline", actual=bmsg[:200], tool=TOOL, reproduction=repro)]
        base = enumerate_schemas(bdir)
    removed, retyped, narrowed, defaults, added = [], [], [], [], []
    for sid, bs in base.items():
        if sid not in cand:
            removed.append(sid)
            continue
        if bs["path"] != cand[sid]["path"]:
            retyped.append(f"{sid}: path {bs['path']} -> {cand[sid]['path']}")
        for k, bk in bs["keys"].items():
            ck = cand[sid]["keys"].get(k)
            if ck is None:
                removed.append(f"{sid}::{k}")
            elif ck["type"] != bk["type"]:
                retyped.append(f"{sid}::{k}: type {bk['type']} -> {ck['type']}")
            else:
                n = _narrowed(bk, ck)
                if n:
                    narrowed.append(f"{sid}::{k}: {n}")
                if ck["default"] != bk["default"]:
                    defaults.append(f"{sid}::{k}: {bk['default']} -> {ck['default']}")
    for sid, cs in cand.items():
        for k in cs["keys"]:
            if sid not in base or k not in base[sid]["keys"]:
                added.append(f"{sid}::{k}")
    ev = {"added": added, "removed": removed, "type_or_path_changed": retyped, "narrowed": narrowed, "default_changed": defaults}
    if removed or retyped or narrowed:
        return [Result("SCH-001", "REVIEW", target, "incompatible GSettings change needs migration evidence or maintainer review", ev,
                       expected="additive keys only, or a tested migration for removed/retyped/narrowed keys",
                       actual=f"removed={len(removed)} retyped={len(retyped)} narrowed={len(narrowed)}", tool=TOOL, reproduction=repro)]
    return [Result("SCH-001", "INFO" if defaults else "PASS", target,
                   f"compatible schema change: +{len(added)} key(s), {len(defaults)} default change(s)", ev, tool=TOOL, reproduction=repro)]
