"""Menta's published channel as a verified build-dependency source."""
import hashlib
import lzma
from pathlib import Path

import pytest

from menta_ci import archive, build, menta_channel as mc
from menta_ci.archive import verify_lock
from menta_ci.targets import load_targets

PACKAGES = b"Package: libmate-desktop-dev\nVersion: 1.29.1-1menta2~deb13\nArchitecture: amd64\n\nPackage: other\nVersion: 2\nArchitecture: all\n"


def fake_site(monkeypatch, tamper=False):
    xz = lzma.compress(PACKAGES)
    release = f"Origin: Menta\nSHA256:\n {hashlib.sha256(xz).hexdigest()} {len(xz)} main/binary-amd64/Packages.xz\n".encode()
    monkeypatch.setattr(archive, "verify_inrelease", lambda raw, keyring: release)
    return lambda url: (xz + b"x" if tamper else xz) if url.endswith("Packages.xz") else b"signed"


def test_repo_is_pinned_to_the_policy_fingerprint():
    r = mc.repo_for("staging")
    assert r.fingerprint == "4A6E90EAE462B7CBEB4A5E86CCF0F94A84E0F75F" and r.channel == "staging" and r.keyring.name == mc.KEYRING_NAME
    with pytest.raises(mc.ChannelError):
        mc.repo_for("nope")


def test_published_reads_the_signed_index(monkeypatch):
    pub = mc.published(mc.repo_for("staging"), fetch=fake_site(monkeypatch))
    assert pub.packages["libmate-desktop-dev"] == {"1.29.1-1menta2~deb13"} and len(pub.packages_sha256) == 64 and pub


def test_a_tampered_index_is_refused(monkeypatch):
    with pytest.raises(mc.ChannelError, match="does not match"):
        mc.published(mc.repo_for("staging"), fetch=fake_site(monkeypatch, tamper=True))


def test_an_unpublished_channel_is_empty_not_an_error():
    def gone(url):
        raise OSError("404")
    pub = mc.published(mc.repo_for("staging"), fetch=gone)
    assert not pub and pub.packages_sha256 == ""


def test_sbuild_gets_the_channel_and_its_key(monkeypatch, tmp_path):
    seen = {}
    repo = mc.repo_for("staging")

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return type("P", (), {"returncode": 1, "stdout": "", "stderr": ""})()
    monkeypatch.setattr(build.subprocess, "run", fake_run)
    build.run_sbuild(tmp_path / "x.dsc", load_targets()["trixie-native"], tmp_path / "o", menta_repo=repo)
    c = seen["cmd"]
    assert c[c.index("--extra-repository") + 1] == "deb https://menta-linux.github.io/apt staging main"
    assert c[c.index("--extra-repository-key") + 1] == str(repo.keyring)
    build.run_sbuild(tmp_path / "x.dsc", load_targets()["trixie-native"], tmp_path / "o2")
    assert "--extra-repository-key" not in seen["cmd"]


def _bi(tmp_path, deps):
    p = tmp_path / "x.buildinfo"
    p.write_text("Installed-Build-Depends:\n" + "".join(f" {n} (= {v}),\n" for n, v in deps) + "Checksums-Sha256:\n")
    return p


class Snap:
    def __init__(self, have): self.have = have
    def suites_providing(self, name, ver): return ["trixie"] if (name, ver) in self.have else []


def test_lock_accepts_channel_versions_and_a_higher_debian_one_but_not_unknown(tmp_path):
    t = load_targets()["trixie-native"]
    pool = {"libmate-desktop-dev": {"1.29.1-1menta2~deb13"}, "libfoo": {"1.0menta"}}
    snap = Snap({("libfoo", "2.0")})
    ok = verify_lock(_bi(tmp_path, [("libmate-desktop-dev", "1.29.1-1menta2~deb13"), ("libfoo", "2.0")]), t, snap, menta_pool=pool)
    assert ok.ok and ok.menta_pool == [("libmate-desktop-dev", "1.29.1-1menta2~deb13")]
    bad = verify_lock(_bi(tmp_path, [("libfoo", "3.0")]), t, snap, menta_pool=pool)
    assert not bad.ok and bad.unknown == [("libfoo", "3.0")]


def test_the_published_index_joins_the_solver_world(tmp_path, monkeypatch):
    from menta_ci.validators.dependency_rules import DepContext
    from types import SimpleNamespace
    snap = SimpleNamespace(suites={})
    t = load_targets()["sid"]
    ctx = DepContext(tmp_path / "bi", t, snap, None, [], None, "amd64", "r", menta_index="Package: libx\nVersion: 1\nArchitecture: amd64\n\n")
    from menta_ci import dose
    monkeypatch.setattr(dose, "write_index", lambda snapshot, d, suites, only=None: [])
    files = ctx.make_index(None)
    assert [f.name for f in files] == ["menta_published_Packages"] and "Package: libx" in files[0].read_text()
