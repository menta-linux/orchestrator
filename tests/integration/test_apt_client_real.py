"""A real apt client (rootless trixie chroot) against the published site. Opt-in: MENTA_RUN_CHROOTS=1 (needs network for the trixie mirror and gnupg)."""
import datetime as dt
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "unit"))
import test_apt_publisher as tp  # noqa: E402
from menta_ci import apt_publisher as ap, chroot_env  # noqa: E402
from menta_ci.artifacts_layer import ArtifactStore  # noqa: E402

pytestmark = [pytest.mark.real, pytest.mark.skipif(not (os.environ.get("MENTA_RUN_CHROOTS") or os.environ.get("MENTA_RUN_BUILDS")), reason="set MENTA_RUN_CHROOTS=1")]
APT = "apt-get -o APT::Sandbox::User=root -y -q"


def pack(site: Path, out: Path) -> Path:
    with tarfile.open(out, "w") as t:
        t.add(site, arcname="site")
    return out


@pytest.fixture(scope="module")
def base():
    return chroot_env.base_tarball("trixie")


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    return tp.genkey(tmp_path_factory.mktemp("k"))


def build_world(tmp, key, extra_gen=False):
    fpr, sec = key
    pol = {**tp.POL, "fingerprint": fpr}
    st = ArtifactStore(tmp / "art")
    tp.accept(st, tmp, "alpha", "1.0-1menta1~deb13", ["alpha"], body="v1")
    sg = ap.Signer(sec, fpr)
    g1 = ap.publish(st, sg, tmp / "site", dt.datetime.now(dt.timezone.utc), pol, tmp / "cache")
    t1 = pack(g1.site, tmp / "g1.tar")
    t2 = None
    if extra_gen:
        tp.accept(st, tmp, "alpha", "1.1-1menta1~deb13", ["alpha"], body="v2")
        g2 = ap.publish(st, sg, tmp / "site", dt.datetime.now(dt.timezone.utc), pol, tmp / "cache")
        t2 = pack(g2.site, tmp / "g2.tar")
    return pol, st, sg, t1, t2


PRE = f"""
rc() {{ echo "@@RC $1 $2"; }}
sec() {{ n=$1; echo "@@BEGIN $n"; shift; "$@" 2>&1 | tail -n 25; r=${{PIPESTATUS[0]}}; echo "@@END $n"; rc "$n" $r; }}
cat > /etc/apt/sources.list <<'L'
deb http://deb.debian.org/debian trixie main
L
rm -f /etc/apt/sources.list.d/*
{APT} update >/dev/null 2>&1; {APT} install gnupg >/dev/null 2>&1; echo "@@GNUPG $(command -v gpg)"
cat > /tmp/fetch.sh <<'F'
#!/bin/sh
cp "${{2#file://}}" "$1"
F
chmod +x /tmp/fetch.sh
mkdir -p /srv && tar -C /srv -xf /stage/g1.tar
export MENTA_URL=file:///srv/site MENTA_FETCH=/tmp/fetch.sh
"""


def go(base, tmp, steps, files, name):
    return chroot_env.run(base, PRE + steps, files, tmp / name)


def phase(run, name):
    return run.phase_rc(name)


def test_clean_install_signed_update_and_upgrade_across_generations(tmp_path, base, key):
    pol, st, sg, g1, g2 = build_world(tmp_path, key, extra_gen=True)
    steps = f"""
sh /srv/site/setup.sh staging; rc setup $?
cat /etc/apt/sources.list.d/menta.list | sed 's/^/@@LIST /'
sec update-1 {APT} update; echo "@@UPDATE1 ok"
sec install-1 {APT} install alpha
echo "@@VERSION1 $(dpkg-query -W -f='${{Version}}' alpha)"
cp /var/lib/apt/lists/*menta* /tmp/ 2>/dev/null; ls /var/lib/apt/lists | grep -c "srv_site" | sed 's/^/@@CACHEDLISTS /'
rm -rf /srv/site && tar -C /srv -xf /stage/g2.tar                                       # the site moves to generation 2 (old pool files are retained)
sec update-2 {APT} update
echo "@@CANDIDATE $(apt-cache policy alpha | awk '/Candidate/ {{print $2}}')"
sec upgrade {APT} install --only-upgrade alpha
echo "@@VERSION2 $(dpkg-query -W -f='${{Version}}' alpha)"
"""
    r = go(base, tmp_path, steps, {"g1.tar": g1, "g2.tar": g2}, "w1")
    assert r.data["GNUPG"][0].endswith("/gpg")
    assert phase(r, "setup") == 0 and "signed-by=" in r.data["LIST"][0] and "trusted" not in r.data["LIST"][0]
    assert phase(r, "update-1") == 0 and phase(r, "install-1") == 0 and r.data["VERSION1"] == ["1.0-1menta1~deb13"]
    assert phase(r, "update-2") == 0 and r.data["CANDIDATE"] == ["1.1-1menta1~deb13"]
    assert phase(r, "upgrade") == 0 and r.data["VERSION2"] == ["1.1-1menta1~deb13"]


def test_a_client_with_cached_old_indices_can_still_download_the_old_version(tmp_path, base, key):
    pol, st, sg, g1, g2 = build_world(tmp_path, key, extra_gen=True)
    steps = f"""
sh /srv/site/setup.sh staging; rc setup $?
sec update-1 {APT} update                                                                # the client now holds generation-1 indices
rm -rf /srv/site && tar -C /srv -xf /stage/g2.tar                                       # the site moves on; the client has NOT run apt update
sec old-install {APT} install alpha=1.0-1menta1~deb13
echo "@@VERSION $(dpkg-query -W -f='${{Version}}' alpha)"
"""
    r = go(base, tmp_path, steps, {"g1.tar": g1, "g2.tar": g2}, "w2")
    assert phase(r, "old-install") == 0 and r.data["VERSION"] == ["1.0-1menta1~deb13"]


def tamper(tmp, g1, how, key):
    d = tmp / f"tamper-{how}"
    with tarfile.open(g1) as t:
        t.extractall(d, filter="data")
    site = d / "site"
    if how == "index":
        (site / "dists/staging/main/binary-amd64/Packages").write_text("Package: evil\nVersion: 9\nArchitecture: amd64\nFilename: pool/evil.deb\nSize: 1\nSHA256: 00\nDescription: x\n")
    elif how == "unsigned":
        for f in ("InRelease", "Release.gpg"):
            (site / "dists/staging" / f).unlink()
    elif how == "wrong-key":
        fpr, sec = tp.genkey(tmp, "Intruder")
        sg = ap.Signer(sec, fpr)
        rel = (site / "dists/staging/Release").read_text()
        (site / "dists/staging/InRelease").write_text(sg.clearsign(rel))
        (site / "dists/staging/Release.gpg").write_text(sg.detach(rel))
    return pack(site, tmp / f"{how}.tar")


@pytest.mark.parametrize("how", ["index", "unsigned", "wrong-key"])
def test_the_client_refuses_tampered_unsigned_or_wrongly_signed_repositories(tmp_path, base, key, how):
    pol, st, sg, g1, _ = build_world(tmp_path, key)
    bad = tamper(tmp_path, g1, how, key)
    steps = f"""
sh /srv/site/setup.sh staging; rc setup $?
rm -rf /srv/site && tar -C /srv -xf /stage/bad.tar
sec update {APT} update
sec install {APT} install alpha
echo "@@INSTALLED $(dpkg-query -W -f='${{Status}}' alpha 2>/dev/null || echo none)"
"""
    r = go(base, tmp_path, steps, {"g1.tar": g1, "bad.tar": bad}, f"w3-{how}")
    out = r.sections["update"] + r.sections["install"]
    assert phase(r, "install") != 0 and r.data["INSTALLED"] == ["none"], out                   # nothing from the bad repository was installed
    assert any(w in out for w in ("not signed", "NO_PUBKEY", "Hash Sum mismatch", "BADSIG", "invalid", "not trusted", "is not available", "Unable to locate", "Failed to fetch", "Bad Release")), out


def test_the_unsigned_flow_cannot_be_forced_by_the_setup_script(tmp_path, base, key):
    pol, st, sg, g1, _ = build_world(tmp_path, key)
    r = go(base, tmp_path, "sh /srv/site/setup.sh unstable; rc setup $?\n", {"g1.tar": g1}, "w4")
    assert phase(r, "setup") == 3                                                                   # a sid channel is refused on a trixie client
