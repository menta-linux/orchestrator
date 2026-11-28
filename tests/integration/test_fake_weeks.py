"""A fake month: upstreams publish releases, snapshots and tags week after week; the REAL weekly pipeline (generated watch, uscan, source preparation,
sbuild probe + production builds, the worker, reconciliation, delivery into the artifacts layer, the signed APT site) must find, build, verify and
publish each one by itself, survive an upstream change that breaks the packaging, and recover when the packaging is fixed.

Only GitHub itself is faked (a localhost server with github.com's URL shapes) and the GitHub runner (the worker runs locally). Opt-in:
MENTA_RUN_BUILDS=1 and the sbuild chroot tarballs (about 20-30 minutes)."""
import datetime as dt
import functools
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))
import fake_github  # noqa: E402
import synth  # noqa: E402
from menta_ci import accept_flow, apt_publisher, attention, authorization as au, deliver, worker  # noqa: E402
from menta_ci.artifacts_layer import ArtifactStore  # noqa: E402
from menta_ci.menta_channel import Published  # noqa: E402
from menta_ci.pipeline import run_candidate  # noqa: E402
from menta_ci.store import Store  # noqa: E402
from menta_ci.transport import MockTransport  # noqa: E402
from menta_ci.weekly import WeeklyConfig, run_weekly  # noqa: E402

CH = Path.home() / ".cache" / "sbuild"
pytestmark = [pytest.mark.real, pytest.mark.skipif(
    not (os.environ.get("MENTA_RUN_BUILDS") and (CH / "trixie-amd64.tar.zst").exists()), reason="set MENTA_RUN_BUILDS=1 and create the sbuild chroot tarballs")]

OWNER = "up"
EPOCH = dt.datetime(2026, 12, 7, 9, 17, tzinfo=dt.timezone.utc)


def files(version: str, text: str = "hello\nworld\n") -> dict[str, str]:
    return {"hello.txt": text + f"v{version}\n", "Makefile": "all:\n\ttrue\ninstall:\n\ttrue\n"}


class Lab:
    def __init__(self, tmp: Path, monkeypatch):
        self.tmp = tmp
        self.gh = fake_github.FakeGitHub(tmp / "github")
        monkeypatch.setenv("MENTA_CI_GITHUB_BASE", self.gh.base)
        self.repos = tmp / "repos"
        self.repos.mkdir()
        self.state, self.work = tmp / "state", tmp / "work"
        priv, _ = au.generate_keypair()
        au.write_keypair(priv, tmp / "keys")
        self.art = ArtifactStore(tmp / "artifacts")
        self.assets = tmp / "assets"
        self.assets.mkdir()
        self.week_no = 0
        self.transport = MockTransport(self._worker, tmp / "runs", base_time=EPOCH.strftime(au.FMT))     # one GitHub for the whole month: run ids keep counting
        self.signer, self.policy = self._signer()
        self.git_up: dict[str, fake_github.GitUpstream] = {}

    def _signer(self):
        home = self.tmp / "gnupg"
        home.mkdir(mode=0o700)
        subprocess.run(["gpg", "--homedir", str(home), "--batch", "--passphrase", "", "--quick-generate-key", "Fake Menta <fake@example.org>", "rsa2048", "sign", "never"],
                       check=True, capture_output=True)
        fpr = [l.split(":")[9] for l in subprocess.run(["gpg", "--homedir", str(home), "--list-secret-keys", "--with-colons"], capture_output=True, text=True).stdout.splitlines()
               if l.startswith("fpr:")][0]
        secret = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--armor", "--export-secret-keys"], capture_output=True, text=True, check=True).stdout
        policy = {**apt_publisher.load_policy(), "fingerprint": fpr}
        return apt_publisher.Signer(secret, fpr), policy

    # ------------------------------------------------------------------ packaging repositories (what lives in pkg-* on GitHub)
    def add_package(self, source: str, policy: str, version: str, base: str = "") -> Path:
        repo = synth.make_pkg_repo(self.repos / f"pkg-{source}", source=source, changelog_version=version)
        (repo / "debian/watch").unlink()
        ctl = repo / "debian/control"
        ctl.write_text(ctl.read_text().replace("Description: t\n t\n", "Description: tiny rehearsal package\n A package that exists only to rehearse automatic updates.\n"))
        (repo / f"debian/{source}.install").write_text(f"hello.txt usr/share/{source}\n")
        toml = f'schema_version = 1\nupstream_url = "{self.gh.base}/{OWNER}/{source}"\nrelease_policy = "{policy}"\n' + (f'snapshot_base = "{base}"\n' if base else "")
        (repo / "debian/menta-ci.toml").write_text(toml)
        (repo / ".github/workflows").mkdir(parents=True)
        (repo / ".github/workflows/build.yml").write_text(synth.conforming_workflow())
        synth.git(repo, "add", "-A")
        synth.git(repo, "commit", "-q", "-m", "enrol")
        return repo

    # ------------------------------------------------------------------ one week
    def _worker(self, repo: str, inputs: dict, out: Path) -> str:
        rec = au.AuthorizationStore(self.state / "authorizations").get(inputs["authorization_id"])
        body = rec["body"]
        f = self.tmp / "auth.json"
        f.write_text(json.dumps(rec))
        src = next(self.work.rglob(body["source"]["filename"]))
        rc = worker.run(f, self.tmp / "keys/public.pem", self.repos / repo.split("/")[1], repo, "build.yml", out, self.tmp / "wrk" / body["candidate_id"][7:19],
                        source_file=src, now=self.now)
        return "success" if rc == 0 else "failure"

    def week(self) -> tuple:
        self.week_no += 1
        self.now = EPOCH + dt.timedelta(days=7 * (self.week_no - 1))
        self.transport.base_time = self.now.strftime(au.FMT)
        cfg = WeeklyConfig(repos_dir=self.repos, state_dir=self.state, work_dir=self.work, public_key=self.tmp / "keys/public.pem", targets=["trixie"],
                           private_key=self.tmp / "keys/private.pem", transport=self.transport,
                           dispatch_enabled=True, clock=lambda: self.now,
                           preflight=functools.partial(run_candidate, menta_provider=lambda ch: Published({}, "")))
        report = run_weekly(cfg)
        store, auths = Store(self.state / "state", clock=lambda: self.now), au.AuthorizationStore(self.state / "authorizations")

        def publish_assets(tag, debs):
            d = self.assets / tag
            d.mkdir(exist_ok=True)
            for p in debs:
                shutil.copyfile(p, d / p.name)
        delivered = deliver.deliver(store, auths, self.art, "up/artifacts", publish_assets, accept_flow.snapshot_validator(self.tmp / "dl"),
                                    au.load_public(self.tmp / "keys/public.pem"), lambda cid: [],
                                    asset_uri=lambda tag, p: f"file://{self.assets / tag / p.name}")
        apt_publisher.publish(self.art, self.signer, self.tmp / "apt", dt.datetime.now(dt.timezone.utc), self.policy, self.tmp / "aptcache",
                              fetch=accept_flow.fetch_asset)
        return report, delivered, store

    def site(self) -> dict[str, str]:
        """{package: version} a client would see in the staging channel, after verifying the signed site."""
        site = (self.tmp / "apt/current").resolve()
        assert apt_publisher.verify_site(site, self.policy["fingerprint"]) == []
        from debian.deb822 import Packages
        txt = (site / "dists/staging/main/binary-amd64/Packages").read_text()
        return {p["Package"]: p["Version"] for p in Packages.iter_paragraphs(txt)}

    def attention_text(self, store) -> str:
        return attention.render(attention.collect(store))


@pytest.fixture
def lab(tmp_path, monkeypatch):
    lab = Lab(tmp_path, monkeypatch)
    yield lab
    lab.gh.close()


def test_a_fake_month(lab):
    gh = lab.gh
    # week 0 world: fa follows releases (with a release asset, like polo), fb rolls a git branch, fc is an upstream that only pushes tags
    gh.release(OWNER, "fa", "1.0", files("1.0"))
    up_b = gh.git_repo(OWNER, "fb")
    up_b.commit(files("b1"), "2026-12-01T10:00:00")
    gh.tag_only(OWNER, "fc", "1.0", files("1.0"))
    lab.add_package("fa", "releases", "0.9-1menta1")
    lab.add_package("fb", "snapshot", "1.0+git20200101.0000000-1menta1", base="1.0")
    lab.add_package("fc", "releases", "0.9-1menta1")

    # ---- week 1: everything is new: found, built, verified, delivered, published without anyone touching anything
    rep, delivered, store = lab.week()
    assert set(delivered.values()) == {"PUBLISHED"} and len(delivered) == 3, (rep.entries, delivered)
    site1 = lab.site()
    assert site1["fa"] == "1.0-1menta1~deb13" and site1["fc"] == "1.0-1menta1~deb13" and site1["fb"].startswith("1.0+git20261201.") , site1
    assert lab.attention_text(store) == ""

    # ---- week 2: upstream quiet: nothing is built, dispatched or republished
    gen = lab.art.channels()["generation"]
    rep, delivered, store = lab.week()
    assert delivered == {} and lab.art.channels()["generation"] == gen and lab.site() == site1

    # ---- week 3: all three upstreams move (a new release with asset, a new commit, a new tag): all are found and updated by themselves
    gh.release(OWNER, "fa", "1.1", files("1.1"))
    up_b.commit(files("b2"), "2026-12-15T10:00:00")
    gh.tag_only(OWNER, "fc", "1.1", files("1.1"))
    rep, delivered, store = lab.week()
    assert set(delivered.values()) == {"PUBLISHED"} and len(delivered) == 3, (rep.entries, delivered)
    site3 = lab.site()
    assert site3["fa"] == "1.1-1menta1~deb13" and site3["fc"] == "1.1-1menta1~deb13" and site3["fb"].startswith("1.0+git20261215."), site3
    assert lab.attention_text(store) == ""

    # ---- week 4: the maintainer carries a patch for fa (week 3's packaging commit); upstream 1.2 rewrites that file: the update is held, nothing regresses,
    #      and the one thing a human must do is named. The other packages keep updating.
    fa = lab.repos / "pkg-fa"
    (fa / "debian/patches").mkdir()
    (fa / "debian/patches/series").write_text("0001-note.patch\n")
    (fa / "debian/patches/0001-note.patch").write_text(synth.PATCH_OK)
    synth.git(fa, "add", "-A"); synth.git(fa, "commit", "-q", "-m", "carry a patch")
    gh.release(OWNER, "fa", "1.2", {"hello.txt": "completely\ndifferent\n", "Makefile": "all:\n\ttrue\ninstall:\n\ttrue\n"})
    up_b.commit(files("b3"), "2026-12-22T10:00:00")
    rep, delivered, store = lab.week()
    site4 = lab.site()
    assert site4["fa"] == "1.1-1menta1~deb13", "a broken update must never replace the working package"
    assert site4["fb"].startswith("1.0+git20261222.")
    text = lab.attention_text(store)
    assert "pkg-fa" in text and "FAIL" in text and "pkg-fb" not in text, text

    # ---- week 5: the human drops the stale patch (their only action); the next weekly run publishes fa 1.2 by itself and the list clears
    synth.git(fa, "rm", "-q", "-r", "debian/patches"); synth.git(fa, "commit", "-q", "-m", "drop the patch")
    rep, delivered, store = lab.week()
    assert lab.site()["fa"] == "1.2-1menta1~deb13", (rep.entries, delivered)
    assert lab.attention_text(store) == ""
