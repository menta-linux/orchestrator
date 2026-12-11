"""Menta's own published channel as a (signed, verified) source for build dependencies.

A package may build-depend on another Menta package (a newer library than Debian ships). The channel a target
feeds (policy/targets.toml `channel`) is added to the build chroot as an extra repository, and the lock check knows exactly which package versions
that channel provided. The index is only used when its InRelease verifies against the vendored key, whose fingerprint is pinned in policy/apt.toml."""
from __future__ import annotations

import hashlib
import lzma
import subprocess
import tomllib
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from debian.deb822 import Packages

from . import archive
from .targets import overlays

POLICY = Path(__file__).resolve().parents[2] / "policy"
KEYRING_NAME = "menta-archive-keyring.gpg"


class ChannelError(Exception):
    pass


@dataclass(frozen=True)
class Published:
    packages: dict[str, set[str]]           # {package: {versions}}
    packages_sha256: str                    # digest of the signed Packages index: what an authorization binds
    index_text: str = field(default="", compare=False, repr=False)   # the verified Packages index itself (a dependency-solver input)

    def __bool__(self) -> bool:
        return bool(self.packages)


@dataclass(frozen=True)
class MentaRepo:
    url: str
    channel: str
    keyring: Path
    fingerprint: str

    @property
    def sources_line(self) -> str:
        return f"deb {self.url} {self.channel} main"


def _fingerprints(keyring: Path) -> set[str]:
    out = subprocess.run(["gpg", "--show-keys", "--with-colons", str(keyring)], capture_output=True, text=True)
    return {ln.split(":")[9] for ln in out.stdout.splitlines() if ln.startswith("fpr:")}


def apt_policy(policy_dir: Path = POLICY) -> dict:
    """policy/apt.toml with the channel/base pairs of every overlay added."""
    cfg = tomllib.loads((policy_dir / "apt.toml").read_text())
    for directory in overlays(policy_dir):
        if (directory / "apt.toml").exists():
            cfg["channel_base"].update(tomllib.loads((directory / "apt.toml").read_text()).get("channel_base", {}))
    return cfg


def repo_for(channel: str, policy_dir: Path = POLICY) -> MentaRepo:
    cfg = apt_policy(policy_dir)
    if channel not in cfg["channel_base"]:
        raise ChannelError(f"unknown channel {channel!r}")
    keyring = policy_dir / KEYRING_NAME
    if cfg["fingerprint"] not in _fingerprints(keyring):
        raise ChannelError("the vendored Menta keyring does not contain the key pinned in policy/apt.toml")
    return MentaRepo(cfg["base_url"].rstrip("/"), channel, keyring, cfg["fingerprint"])


def _get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def published(repo: MentaRepo, arch: str = "amd64", fetch=_get) -> Published:
    """{package: {versions}} the channel currently publishes, from an InRelease-verified, hash-checked Packages index.
    An empty or not yet published channel is simply empty; a signature or hash problem is an error."""
    try:
        raw = fetch(f"{repo.url}/dists/{repo.channel}/InRelease")
    except OSError:
        return Published({}, "")                               # nothing published (yet): the build then depends on Debian alone
    release = archive.verify_inrelease(raw, str(repo.keyring)).decode()
    want = {}
    sect = None
    for line in release.splitlines():
        if line.startswith("SHA256:"):
            sect = "sha"
        elif not line.startswith(" "):
            sect = None
        elif sect == "sha":
            h, _size, name = line.split()
            want[name] = h
    name = f"main/binary-{arch}/Packages.xz"
    if name not in want:
        return Published({}, "")
    data = fetch(f"{repo.url}/dists/{repo.channel}/{name}")
    if hashlib.sha256(data).hexdigest() != want[name]:
        raise ChannelError(f"{repo.channel}: Packages index does not match its signed Release")
    out: dict[str, set[str]] = {}
    text = lzma.decompress(data).decode()
    for para in Packages.iter_paragraphs(text):
        out.setdefault(para["Package"], set()).add(para["Version"])
    return Published(out, want[name], text)
