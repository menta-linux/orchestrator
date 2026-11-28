"""Candidate identity (plan 4.2): hash of source + packaging + target + arch + env + policy."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import jsonschema

from .results import load_schema


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def candidate_id(fields: dict) -> str:
    jsonschema.validate(fields, load_schema("candidate.schema.json"))
    return "sha256:" + hashlib.sha256(canonical(fields)).hexdigest()


def policy_digest(policy_dir: Path) -> str:
    """Digest of every file under policy/ in sorted order: a policy change changes candidate identity."""
    h = hashlib.sha256()
    for p in sorted(policy_dir.rglob("*")):
        if p.is_file():
            h.update(p.relative_to(policy_dir).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def content_digest(path: Path) -> str:
    """Digest of what an archive *contains*: the decompressed stream. GitHub regenerates tag archives, so the compressed bytes of an unchanged tag differ
    from fetch to fetch while the content does not; tamper detection must compare content, never compression."""
    import bz2
    import gzip
    import lzma
    opener = {".gz": gzip.open, ".tgz": gzip.open, ".xz": lzma.open, ".bz2": bz2.open}.get(path.suffix)
    if opener is None:
        return sha256_file(path)
    h = hashlib.sha256()
    try:
        with opener(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except (OSError, EOFError, lzma.LZMAError):
        return sha256_file(path)
    return h.hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path) -> str:
    """Deterministic digest of a file tree (paths, symlink targets, content)."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix().encode()
        if p.is_symlink():
            h.update(b"L" + rel + b"\0" + str(p.readlink()).encode() + b"\0")
        elif p.is_file():
            h.update(b"F" + rel + b"\0" + sha256_file(p).encode() + b"\0")
    return h.hexdigest()
