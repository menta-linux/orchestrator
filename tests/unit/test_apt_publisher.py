"""Signed, manifest-driven publication with real gpg/gpgv and real .deb files (no network)."""
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from menta_ci import apt_publisher as ap
from menta_ci.accept_flow import fetch_asset
from menta_ci.artifacts_layer import ArtifactStore

NOW = dt.datetime(2026, 12, 7, 9, 0, 0, tzinfo=dt.timezone.utc)
POL = ap.load_policy()


def genkey(tmp: Path, name="Menta Test"):
    home = tmp / f"gh-{name.replace(' ', '')}"
    home.mkdir(mode=0o700)
    subprocess.run(["gpg", "--homedir", str(home), "--batch", "--passphrase", "", "--quick-gen-key", f"{name} <t@invalid>", "default", "default", "never"], check=True, capture_output=True)
    fpr = next(l.split(":")[9] for l in subprocess.run(["gpg", "--homedir", str(home), "--list-keys", "--with-colons"], capture_output=True, text=True).stdout.splitlines() if l.startswith("fpr:"))
    sec = subprocess.run(["gpg", "--homedir", str(home), "--armor", "--export-secret-keys", fpr], capture_output=True, text=True).stdout
    return fpr, sec


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    return genkey(tmp_path_factory.mktemp("k"))


def mkdeb(tmp, name, version, source, arch="amd64", body="x"):
    root = tmp / f"r-{name}-{version}"
    shutil.rmtree(root, ignore_errors=True)
    (root / "DEBIAN").mkdir(parents=True)
    (root / "DEBIAN/control").write_text(f"Package: {name}\nSource: {source}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: T <t@e.org>\nDescription: t\n")
    (root / "usr/share/doc").mkdir(parents=True)
    (root / f"usr/share/doc/{name}").write_text(body)
    out = tmp / "debs" / f"{name}_{version}_{arch}.deb"
    out.parent.mkdir(exist_ok=True)
    subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(root), str(out)], check=True, capture_output=True)
    return out


def accept(store, tmp, source, version, pkgs, target="trixie", body="x"):
    packages, bid = [], "sha256:" + hashlib.sha256(f"{source}{version}{target}{body}".encode()).hexdigest()
    for p in pkgs:
        d = mkdeb(tmp, p, version, source, body=body)
        packages.append({"package": p, "version": version, "architecture": "amd64", "source": source, "build_id": bid, "file": d.name, "size": d.stat().st_size,
                         "sha256": hashlib.sha256(d.read_bytes()).hexdigest(), "uri": f"file://{d}"})
    store.ingest_build({"schema_version": 1, "build_id": bid, "authorization_id": "a" * 64, "source_package": source, "upstream_version": version.split("-")[0], "version": version,
                        "target": target, "build_environment": "trixie-native", "architecture": "amd64", "packaging_commit": "c" * 40, "source_sha256": "b" * 64,
                        "packages": packages, "evidence": [], "dependencies": {"build_backports": [], "runtime_backports": []}})
    return store.accept(bid, lambda s: [])


@pytest.fixture
def world(tmp_path, key):
    fpr, sec = key
    pol = {**POL, "fingerprint": fpr}
    st = ArtifactStore(tmp_path / "art")
    accept(st, tmp_path, "alpha", "1.0-1", ["alpha", "alpha-data"])
    accept(st, tmp_path, "beta", "2.0-1", ["beta"], target="sid")
    return st, ap.Signer(sec, fpr), pol, tmp_path


def pub(world, root=None, **kw):
    st, sg, pol, tmp = world
    return ap.publish(st, sg, root or tmp / "site", NOW, pol, tmp / "cache", **kw)


def packages(site, suite):
    from debian.deb822 import Deb822
    return [(p["Package"], p["Version"], p["Filename"]) for p in Deb822.iter_paragraphs((site / "dists" / suite / "main/binary-amd64/Packages").read_text(), use_apt_pkg=False)]


# ---------------- what gets published ----------------
def test_publishes_exactly_what_channels_json_names_signed_and_verified(world):
    r = pub(world)
    site = r.site
    assert (site.parent / "current").resolve() == site and ap.verify_site(site, world[2]["fingerprint"]) == []
    assert [(n, v) for n, v, _ in packages(site, "staging")] == [("alpha", "1.0-1"), ("alpha-data", "1.0-1")]
    assert [(n, v) for n, v, _ in packages(site, "unstable")] == [("beta", "2.0-1")] and packages(site, "stable") == []        # stable has no snapshot: empty, still signed
    assert all(f.startswith("pool/trixie/") for *_, f in packages(site, "staging")) and packages(site, "unstable")[0][2].startswith("pool/sid/")    # no pool collisions between bases
    for suite in ("stable", "staging", "unstable"):
        assert all((site / "dists" / suite / f).exists() for f in ("InRelease", "Release", "Release.gpg"))
    assert world[0].state()["pending"] is False and world[0].deployed()["generation"] == r.generation


def test_by_hash_copies_and_release_flags(world):
    site = pub(world).site
    rel = (site / "dists/staging/Release").read_text()
    assert "Acquire-By-Hash: yes" in rel and "Suite: staging" in rel
    for line in rel.split("SHA256:")[1].splitlines():
        if line.strip():
            h, _, name = line.split()
            assert (site / "dists/staging/main/binary-amd64/by-hash/SHA256" / h).read_bytes() == (site / "dists/staging" / name).read_bytes()


def test_publication_is_deterministic(world, tmp_path):
    a = pub(world, tmp_path / "s1").site
    b = pub(world, tmp_path / "s2").site
    for rel in ("dists/staging/Release", "dists/staging/main/binary-amd64/Packages", "dists/unstable/main/binary-amd64/Packages.gz", "dists/staging/InRelease".replace("InRelease", "Release")):
        assert (a / rel).read_bytes() == (b / rel).read_bytes()


# ---------------- hard failures: nothing is deployed, nothing is replaced ----------------
@pytest.mark.parametrize("secret", [None, "", "   \n"])
def test_a_missing_signing_key_is_a_hard_failure_never_an_unsigned_publication(key, secret):
    with pytest.raises(ap.PublishError, match="no signing key configured"):
        ap.Signer(secret, key[0])


def test_a_key_with_the_wrong_fingerprint_is_refused(tmp_path, key):
    other_fpr, other_sec = genkey(tmp_path, "Someone Else")
    with pytest.raises(ap.PublishError, match="not the expected"):
        ap.Signer(other_sec, key[0])
    with pytest.raises(ap.PublishError, match="cannot import"):
        ap.Signer("not a key", key[0])


def test_a_missing_or_altered_asset_blocks_the_whole_publication_and_keeps_the_old_site(world, tmp_path):
    st, sg, pol, tmp = world
    first = pub(world)
    deb = next((tmp / "debs").glob("beta_*.deb"))
    accept(st, tmp, "gamma", "3.0-1", ["gamma"])
    gamma = next((tmp / "debs").glob("gamma_*.deb"))
    gamma.unlink()                                                                       # partial asset upload
    (tmp / "cache" / gamma.name).unlink(missing_ok=True)
    with pytest.raises(ap.PublishError, match="unavailable or altered"):
        pub(world)
    assert (tmp / "site" / "current").resolve() == first.site and st.deployed()["generation"] == first.generation and st.state()["pending"]
    assert not list((tmp / "site").glob(".building-*"))                                  # no half-built site left behind
    gamma.write_bytes(b"corrupt bytes")                                                  # asset present but altered
    with pytest.raises(ap.PublishError, match="unavailable or altered"):
        pub(world)


def test_a_stale_run_cannot_overwrite_a_newer_deployment(world):
    st = world[0]
    pub(world)
    d = st.root / "deployed.json"
    d.write_text(json.dumps({"generation": 99, "channels": {}}))
    with pytest.raises(ap.PublishError, match="stale run"):
        pub(world)


def test_verify_site_catches_every_kind_of_tampering(world, tmp_path):
    fpr = world[2]["fingerprint"]
    site = pub(world, tmp_path / "t").site
    cases = {
        "index": lambda s: (s / "dists/staging/main/binary-amd64/Packages").write_text("Package: evil\n"),
        "pool": lambda s: next((s / "pool/trixie").rglob("*.deb")).write_bytes(b"evil"),
        "unsigned": lambda s: (s / "dists/unstable/InRelease").unlink(),
        "release": lambda s: (s / "dists/staging/Release").write_text((s / "dists/staging/Release").read_text().replace("staging", "stagin2", 1)),
        "key": lambda s: (s / "menta.gpg").write_bytes(genkey(tmp_path, "Intruder")[1].encode()),
    }
    for name, tamper in cases.items():
        copy = tmp_path / f"copy-{name}"
        shutil.copytree(site, copy)
        tamper(copy)
        assert ap.verify_site(copy, fpr), name


def test_an_unverifiable_render_is_never_swapped_in(world, monkeypatch):
    first = pub(world)
    accept(world[0], world[3], "delta", "4.0-1", ["delta"])
    monkeypatch.setattr(ap, "verify_site", lambda *a, **k: ["forced failure"])
    with pytest.raises(ap.PublishError, match="does not verify"):
        pub(world)
    assert (world[3] / "site" / "current").resolve() == first.site


# ---------------- atomic switch, retention ----------------
def test_new_generation_swaps_atomically_and_older_pool_files_stay_for_cached_indices(world):
    st, sg, pol, tmp = world
    g1 = pub(world)
    old_files = {f for *_, f in packages(g1.site, "staging")}
    accept(st, tmp, "alpha", "1.1-1", ["alpha", "alpha-data"], body="new")
    g2 = pub(world)
    assert (tmp / "site" / "current").resolve() == g2.site and g2.generation > g1.generation
    assert {v for _, v, _ in packages(g2.site, "staging")} == {"1.1-1"}
    assert all((g2.site / f).exists() for f in old_files)                                # a client holding the old index can still download
    assert not any(f in {x for *_, x in packages(g2.site, "staging")} for f in old_files)


def test_old_site_directories_are_pruned_to_the_configured_number(world):
    st, sg, pol, tmp = world
    for i in range(4):
        accept(st, tmp, f"src{i}", "1.0-1", [f"src{i}"])
        pub(world)
    assert len(list((tmp / "site").glob("site-*"))) == 2                                  # current + 1 previous


# ---------------- client setup script ----------------
def setup_env(tmp, site, fpr_ok=True, codename="trixie", debver="13.2", os_id="debian", bad_key=None):
    osr = tmp / "os-release"
    osr.write_text(f"ID={os_id}\nVERSION_CODENAME={codename}\n")
    dv = tmp / "debian_version"
    dv.write_text(debver + "\n")
    fetch = tmp / "fetch.sh"
    fetch.write_text(f'#!/bin/sh\ncp "{bad_key or site / "menta.gpg"}" "$1"\n')
    fetch.chmod(0o755)
    return {"PATH": os.environ["PATH"], "MENTA_OS_RELEASE": str(osr), "MENTA_DEBIAN_VERSION": str(dv), "MENTA_FETCH": str(fetch), "MENTA_KEYRING": str(tmp / "out/menta.gpg"),
            "MENTA_SOURCES_LIST": str(tmp / "out/menta.list"), "MENTA_PREFERENCES": str(tmp / "out/pref")}


def run_setup(tmp, site, *args, **kw):
    return subprocess.run(["sh", str(site / "setup.sh"), *args], env=setup_env(tmp, site, **kw), capture_output=True, text=True)


def test_setup_pairs_channels_with_the_right_debian_base(world, tmp_path):
    site = pub(world).site
    t = tmp_path / "c"
    t.mkdir()
    r = run_setup(t, site, "stable")
    assert r.returncode == 0 and (t / "out/menta.list").read_text() == f"deb [signed-by={t}/out/menta.gpg] {POL['base_url']} stable main\n"
    assert not [l for l in (site / "setup.sh").read_text().splitlines() if "trusted=yes" in l and not l.lstrip().startswith("#")]
    assert run_setup(t, site, "staging").returncode == 0
    assert run_setup(t, site, "unstable", codename="trixie", debver="13.2").returncode == 3                      # sid channel on trixie
    assert run_setup(t, site, "stable", codename="forky", debver="forky/sid").returncode == 3                    # stable channel on sid
    assert run_setup(t, site, "unstable", codename="forky", debver="forky/sid").returncode == 0
    r = run_setup(t, site, "unstable", codename="forky", debver="forky")                                         # testing is NOT sid
    assert r.returncode == 3 and "testing is NOT sid" in r.stderr
    assert run_setup(t, site, "stable", os_id="ubuntu").returncode == 3
    assert run_setup(t, site, "nightly").returncode == 2


def test_setup_refuses_a_key_with_an_unexpected_fingerprint(world, tmp_path):
    site = pub(world).site
    t = tmp_path / "c"
    t.mkdir()
    bad = tmp_path / "other.gpg"
    home = tmp_path / "gh-bad"; home.mkdir(mode=0o700)
    subprocess.run(["gpg", "--homedir", str(home), "--batch", "--passphrase", "", "--quick-gen-key", "X <x@y>", "default", "default", "never"], check=True, capture_output=True)
    bad.write_bytes(subprocess.run(["gpg", "--homedir", str(home), "--export"], capture_output=True).stdout)
    r = run_setup(t, site, "stable", bad_key=bad)
    assert r.returncode == 4 and "fingerprint" in r.stderr and not (t / "out/menta.gpg").exists()


def test_setup_with_backports_adds_only_a_notautomatic_pin_priority_100(world, tmp_path):
    site = pub(world).site
    t = tmp_path / "c"; t.mkdir()
    assert run_setup(t, site, "stable", "--with-backports").returncode == 0
    assert "trixie-backports" in (t / "out/menta.list").read_text() and "Pin-Priority: 100" in (t / "out/pref").read_text()
    t2 = tmp_path / "c2"; t2.mkdir()
    run_setup(t2, site, "stable")
    assert not (t2 / "out/pref").exists() and "trixie-backports" not in (t2 / "out/menta.list").read_text()           # never on by default


def test_a_validly_signed_but_different_inrelease_is_detected(world, tmp_path):
    """apt trusts InRelease first. A correctly signed InRelease that disagrees with Release must not pass verification."""
    st, sg, pol, tmp = world
    site = pub(world, tmp_path / "t").site
    rel = (site / "dists/staging/Release").read_text()
    (site / "dists/staging/InRelease").write_text(sg.clearsign(rel.replace("Suite: staging", "Suite: staging-evil")))     # signed by the right key
    problems = ap.verify_site(site, pol["fingerprint"])
    assert any("InRelease and Release differ" in p for p in problems) and not any("does not verify against menta.gpg" in p for p in problems)


def test_setup_pairs_the_ubuntu_channel_with_ubuntu_26_04_only(world, tmp_path):
    site = pub(world).site
    assert (site / "dists/resolute/InRelease").exists()
    t = tmp_path / "c"
    t.mkdir()
    assert run_setup(t, site, "resolute", codename="resolute", debver="trixie/sid", os_id="ubuntu").returncode == 0
    assert run_setup(t, site, "resolute", codename="noble", debver="trixie/sid", os_id="ubuntu").returncode == 3
    assert run_setup(t, site, "resolute").returncode == 3                    # not on Debian
    assert run_setup(t, site, "stable", codename="resolute", os_id="ubuntu").returncode == 3
