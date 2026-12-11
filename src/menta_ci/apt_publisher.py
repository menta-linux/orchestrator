"""Signed, manifest-driven APT publication (plan 9). `apt` never builds, discovers or chooses: it renders exactly what channels.json names.

Hard rules: every asset is fetched and digest-checked; the signing key must be present and have the expected fingerprint (no unsigned
fallback, no `[trusted=yes]`); the site is built privately, verified, and only then swapped in; the previous deployment survives any failure.
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import lzma
import os
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from debian.deb822 import Deb822

from .accept_flow import fetch_asset
from .artifacts_layer import ArtifactError, ArtifactStore, CHANNELS
from .menta_channel import apt_policy
from .targets import DEFAULT_POLICY


class PublishError(Exception):
    pass


def load_policy(policy_dir: Path = DEFAULT_POLICY) -> dict:
    return apt_policy(policy_dir)


# ------------------------------------------------------------------------------------------------ signing
class Signer:
    """A throw-away GNUPGHOME holding the signing key. A missing key or a fingerprint mismatch is a hard failure."""

    def __init__(self, key_text: str | None, expected_fingerprint: str):
        if not key_text or not key_text.strip():
            raise PublishError("no signing key configured: refusing to publish (an unsigned repository is never an acceptable fallback)")
        self.home = Path(tempfile.mkdtemp(prefix="menta-gnupg-"))
        self.home.chmod(0o700)
        p = subprocess.run(["gpg", "--homedir", str(self.home), "--batch", "--import"], input=key_text, capture_output=True, text=True)
        if p.returncode:
            self.close()
            raise PublishError(f"cannot import the signing key: {p.stderr.strip()[-200:]}")
        out = subprocess.run(["gpg", "--homedir", str(self.home), "--batch", "--list-secret-keys", "--with-colons"], capture_output=True, text=True).stdout
        fprs = [l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:")]
        if expected_fingerprint.upper() not in [f.upper() for f in fprs]:
            self.close()
            raise PublishError(f"signing key fingerprint {fprs[:1]} is not the expected {expected_fingerprint}: refusing to sign with a different key")
        self.fingerprint = expected_fingerprint.upper()

    def _gpg(self, *args: str, data: bytes | None = None) -> bytes:
        p = subprocess.run(["gpg", "--homedir", str(self.home), "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", "", "--local-user", self.fingerprint, *args],
                           input=data, capture_output=True)
        if p.returncode:
            raise PublishError(f"gpg failed: {p.stderr.decode(errors='replace')[-200:]}")
        return p.stdout

    def clearsign(self, text: str) -> str:
        return self._gpg("--clearsign", data=text.encode()).decode()

    def detach(self, text: str) -> str:
        return self._gpg("--armor", "--detach-sign", data=text.encode()).decode()

    def public_armor(self) -> bytes:
        return self._gpg("--armor", "--export", self.fingerprint)

    def public_binary(self) -> bytes:
        return self._gpg("--export", self.fingerprint)

    def close(self) -> None:
        shutil.rmtree(self.home, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ rendering
def _hashes(data: bytes) -> dict:
    return {"MD5sum": hashlib.md5(data).hexdigest(), "SHA256": hashlib.sha256(data).hexdigest()}


def pool_path(base: str, source: str, file: str) -> str:
    prefix = source[:4] if source.startswith("lib") else source[:1]
    return f"pool/{base}/main/{prefix}/{source}/{file}"


def _packages_text(snap: dict | None, files: dict[str, Path]) -> str:
    if not snap:
        return ""
    paras = []
    for p in snap["packages"]:
        deb = files[p["sha256"]]
        c = Deb822(subprocess.run(["dpkg-deb", "-f", str(deb)], capture_output=True, text=True, check=True).stdout)
        if (c["Package"], c["Version"], c["Architecture"]) != (p["package"], p["version"], p["architecture"]):
            raise PublishError(f"{p['file']}: control data says {c['Package']} {c['Version']} {c['Architecture']}, the manifest says {p['package']} {p['version']} {p['architecture']}")
        data = deb.read_bytes()
        c["Filename"] = pool_path(snap["base"], p["source"], p["file"])
        c["Size"] = str(len(data))
        c["MD5sum"] = hashlib.md5(data).hexdigest()
        c["SHA256"] = hashlib.sha256(data).hexdigest()
        paras.append(c.dump())
    return "\n".join(paras)


def render_site(store: ArtifactStore, out: Path, signer: Signer, now: dt.datetime, policy: dict, cache: Path, fetch=fetch_asset, previous_site: Path | None = None) -> dict:
    ch = store.channels()
    out.mkdir(parents=True)
    arch = policy["architectures"][0]
    keep: dict[str, Path] = {}
    for name in CHANNELS:
        snap = store.snapshot(ch["channels"][name]["snapshot"])
        if ch["channels"][name]["snapshot"] and snap is None:
            raise PublishError(f"channel {name} points at a missing snapshot {ch['channels'][name]['snapshot']}")
        if snap:
            problems = store.verify_snapshot(snap["snapshot_id"])
            if problems:
                raise PublishError(f"channel {name}: snapshot {snap['snapshot_id']} does not verify: {problems[0]}")
        files = {}
        for p in (snap["packages"] if snap else []):
            try:
                files[p["sha256"]] = fetch(p, cache)                   # digest-checked: a missing or altered asset fails the whole publication
            except (ArtifactError, OSError) as e:
                raise PublishError(f"channel {name}: asset {p['file']} unavailable or altered: {e}") from e
            target = out / pool_path(snap["base"], p["source"], p["file"])
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                shutil.copyfile(files[p["sha256"]], target)
            keep[str(target.relative_to(out))] = target
        text = _packages_text(snap, files)
        idx = out / "dists" / name / "main" / f"binary-{arch}"
        idx.mkdir(parents=True)
        blobs = {"Packages": text.encode(), "Packages.gz": gzip.compress(text.encode(), mtime=0), "Packages.xz": lzma.compress(text.encode())}
        entries = {}
        for fn, blob in blobs.items():
            (idx / fn).write_bytes(blob)
            rel = f"main/binary-{arch}/{fn}"
            h = _hashes(blob)
            entries[rel] = (len(blob), h)
            byhash = idx / "by-hash" / "SHA256"
            byhash.mkdir(parents=True, exist_ok=True)
            (byhash / h["SHA256"]).write_bytes(blob)
        release = {"Origin": policy["origin"], "Label": policy["origin"], "Suite": name, "Codename": name, "Date": now.strftime("%a, %d %b %Y %H:%M:%S UTC"),
                   "Architectures": " ".join(policy["architectures"]), "Components": " ".join(policy["components"]), "Acquire-By-Hash": "yes",
                   "Description": f"Menta Linux {name} channel (snapshot {ch['channels'][name]['snapshot'] or 'empty'}, generation {ch['generation']})"}
        lines = [f"{k}: {v}" for k, v in release.items()]
        lines.append("MD5Sum:")
        lines += [f" {h['MD5sum']} {n:>16} {rel}" for rel, (n, h) in sorted(entries.items())]
        lines.append("SHA256:")
        lines += [f" {h['SHA256']} {n:>16} {rel}" for rel, (n, h) in sorted(entries.items())]
        rtxt = "\n".join(lines) + "\n"
        (out / "dists" / name / "Release").write_text(rtxt)
        (out / "dists" / name / "InRelease").write_text(signer.clearsign(rtxt))
        (out / "dists" / name / "Release.gpg").write_text(signer.detach(rtxt))
    # older pool files stay available for clients that still hold the previous indices
    if previous_site and previous_site.exists():
        for f in (previous_site / "pool").rglob("*.deb"):
            rel = f.relative_to(previous_site)
            if str(rel) not in keep:
                (out / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, out / rel)
    (out / "menta.gpg").write_bytes(signer.public_binary())
    (out / "menta.asc").write_bytes(signer.public_armor())
    (out / "setup.sh").write_text(render_setup(policy))
    (out / "setup.sh").chmod(0o755)
    store.render_status(out / "status")
    (out / "generation.json").write_text(__import__("json").dumps({"generation": ch["generation"], "channels": {c: ch["channels"][c]["snapshot"] for c in CHANNELS}}, indent=1, sort_keys=True))
    return {"generation": ch["generation"]}


# ------------------------------------------------------------------------------------------------ verification (before anything is deployed)
def verify_site(site: Path, fingerprint: str) -> list[str]:
    """Independent re-check of a rendered site with gpgv and the published key: signatures, hashes of every index, every pool file."""
    problems: list[str] = []
    key = site / "menta.gpg"
    if not key.exists():
        return ["menta.gpg (the public key) is missing"]
    with tempfile.TemporaryDirectory() as td:
        shown = subprocess.run(["gpg", "--show-keys", "--with-colons", str(key)], capture_output=True, text=True).stdout
        fprs = [l.split(":")[9] for l in shown.splitlines() if l.startswith("fpr:")]
        if fingerprint.upper() not in [f.upper() for f in fprs]:
            problems.append(f"published key fingerprint {fprs[:1]} != expected {fingerprint}")
        for suite in sorted((site / "dists").iterdir()):
            inr, rel = suite / "InRelease", suite / "Release"
            if not inr.exists() or not rel.exists() or not (suite / "Release.gpg").exists():
                problems.append(f"{suite.name}: InRelease/Release/Release.gpg missing (unsigned suite)")
                continue
            out = Path(td) / f"{suite.name}.release"
            if subprocess.run(["gpgv", "--keyring", str(key), "--output", str(out), str(inr)], capture_output=True).returncode:
                problems.append(f"{suite.name}: InRelease signature does not verify against menta.gpg")
                continue
            if out.read_text() != rel.read_text():
                problems.append(f"{suite.name}: InRelease and Release differ")
            if subprocess.run(["gpgv", "--keyring", str(key), str(suite / "Release.gpg"), str(rel)], capture_output=True).returncode:
                problems.append(f"{suite.name}: Release.gpg does not verify")
            sec = False
            for line in rel.read_text().splitlines():
                if line.startswith("SHA256:"):
                    sec = True
                    continue
                if sec and line.startswith(" "):
                    h, size, name = line.split()
                    f = suite / name
                    if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest() != h or f.stat().st_size != int(size):
                        problems.append(f"{suite.name}: {name} does not match the signed Release")
                    elif name.endswith("Packages"):
                        for para in Deb822.iter_paragraphs(f.read_text(), use_apt_pkg=False):
                            d = site / para["Filename"]
                            if not d.exists() or hashlib.sha256(d.read_bytes()).hexdigest() != para["SHA256"] or d.stat().st_size != int(para["Size"]):
                                problems.append(f"{suite.name}: {para['Filename']} missing or different from its index entry")
                elif sec and not line.startswith(" "):
                    sec = False
    return problems


# ------------------------------------------------------------------------------------------------ client setup
def render_setup(policy: dict) -> str:
    pairs = " ".join(f"{k}={v}" for k, v in sorted(policy["channel_base"].items()))
    return f"""#!/bin/sh
# Menta Linux client setup (generated). Usage: setup.sh [stable|staging|unstable|resolute] [--with-backports]
# Pairs each channel with the distribution it was built for, verifies the signing key fingerprint, and never uses [trusted=yes].
set -eu
CHANNEL=${{1:-stable}}; WITH_BPO=no; [ "${{2:-}}" = "--with-backports" ] && WITH_BPO=yes
URL="${{MENTA_URL:-{policy['base_url']}}}"
EXPECTED="{policy['fingerprint']}"
PAIRS="{pairs}"
OS_RELEASE="${{MENTA_OS_RELEASE:-/etc/os-release}}"; DEBVER_FILE="${{MENTA_DEBIAN_VERSION:-/etc/debian_version}}"
KEYRING="${{MENTA_KEYRING:-/usr/share/keyrings/menta.gpg}}"; LIST="${{MENTA_SOURCES_LIST:-/etc/apt/sources.list.d/menta.list}}"
want=""; for p in $PAIRS; do [ "${{p%%=*}}" = "$CHANNEL" ] && want="${{p#*=}}"; done
[ -n "$want" ] || {{ echo "unknown channel '$CHANNEL' (stable, staging, unstable, resolute)" >&2; exit 2; }}
. "$OS_RELEASE"
case "$want" in resolute) distro=ubuntu ;; *) distro=debian ;; esac
[ "${{ID:-}}" = "$distro" ] || {{ echo "channel '$CHANNEL' is built for $distro; this system is '${{ID:-unknown}}'" >&2; exit 3; }}
case "$want" in
  trixie) [ "${{VERSION_CODENAME:-}}" = trixie ] || {{ echo "channel '$CHANNEL' is built for Debian 13 (trixie); this system is '${{VERSION_CODENAME:-unknown}}'" >&2; exit 3; }} ;;
  resolute) [ "${{VERSION_CODENAME:-}}" = resolute ] || {{ echo "channel '$CHANNEL' is built for Ubuntu 26.04 (resolute); this system is '${{VERSION_CODENAME:-unknown}}'" >&2; exit 3; }} ;;
  sid)    grep -q sid "$DEBVER_FILE" 2>/dev/null || {{ echo "channel '$CHANNEL' is built for Debian unstable (sid); this system is not sid (testing is NOT sid)" >&2; exit 3; }} ;;
esac
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
${{MENTA_FETCH:-wget -q -O}} "$tmp" "$URL/menta.gpg"
got=$(gpg --show-keys --with-colons "$tmp" | awk -F: '$1=="fpr"{{print $10; exit}}')
[ "$got" = "$EXPECTED" ] || {{ echo "refusing: the downloaded key has fingerprint $got, expected $EXPECTED" >&2; exit 4; }}
install -d -m 0755 "$(dirname "$KEYRING")" "$(dirname "$LIST")"
install -m 0644 "$tmp" "$KEYRING"
echo "deb [signed-by=$KEYRING] $URL $CHANNEL main" > "$LIST"
if [ "$WITH_BPO" = yes ] && [ "$want" = trixie ]; then
  echo "deb http://deb.debian.org/debian trixie-backports main" >> "$LIST"
  printf 'Package: *\\nPin: release a=trixie-backports\\nPin-Priority: 100\\n' > "${{MENTA_PREFERENCES:-/etc/apt/preferences.d/menta-backports}}"
fi
echo "Menta Linux channel '$CHANNEL' configured. Run: apt update"
"""


# ------------------------------------------------------------------------------------------------ the whole publication
@dataclass
class PublishResult:
    generation: int
    site: Path
    deployed: bool


def publish(store: ArtifactStore, signer: Signer, root: Path, now: dt.datetime, policy: dict | None = None, cache: Path | None = None,
            fetch=fetch_asset) -> PublishResult:
    """Render -> verify -> atomically swap `root/current`. Any failure leaves the previous deployment and `deployed.json` untouched."""
    policy = policy or load_policy()
    root.mkdir(parents=True, exist_ok=True)
    gen = store.channels()["generation"]
    dep = store.deployed()["generation"]
    if gen < dep:
        raise PublishError(f"stale run: generation {gen} is older than the deployed {dep}")
    cache = cache or root / ".asset-cache"
    cache.mkdir(parents=True, exist_ok=True)
    cur = root / "current"
    previous = cur.resolve() if cur.exists() else None
    work = root / f".building-{gen}"
    shutil.rmtree(work, ignore_errors=True)
    try:
        render_site(store, work, signer, now, policy, cache, fetch, previous)
        problems = verify_site(work, policy["fingerprint"])
        if problems:
            raise PublishError(f"the rendered site does not verify: {problems[0]}")
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        raise
    final = root / f"site-{gen}"
    shutil.rmtree(final, ignore_errors=True)
    work.rename(final)
    tmp_link = root / ".current.tmp"
    tmp_link.unlink(missing_ok=True)
    tmp_link.symlink_to(final.name)
    os.replace(tmp_link, cur)                                           # atomic switch: clients see the old site or the new one, never half of either
    store.mark_deployed(gen)
    keep = policy.get("keep_previous_generations", 1)
    olds = sorted((p for p in root.glob("site-*") if p != final), key=lambda p: int(p.name.split("-")[1]))
    for p in olds[:-keep] if keep else olds:
        shutil.rmtree(p, ignore_errors=True)
    return PublishResult(gen, final, True)
