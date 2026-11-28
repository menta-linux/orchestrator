"""One switch per package: debian/menta-ci.toml `release_policy = "releases" | "snapshot"` decides how a package follows upstream; the uscan watch
is *generated* from it and from the package's upstream URL (debian/control Homepage, or `upstream_url`). An explicit debian/watch still wins
(escape hatch for upstreams that are not on GitHub). Nothing here knows a package name."""
from __future__ import annotations

import os
import re
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from debian.changelog import Changelog

from . import menta_toml
from .debian import compare_versions

ASSET = re.compile(r"^(?P<prefix>.+?)-v?(?P<ver>\d[\d.]*)\.tar\.(?P<ext>xz|bz2|gz)$")
EXT_RANK = {"xz": 0, "bz2": 1, "gz": 2}


class WatchError(Exception):
    pass


@dataclass(frozen=True)
class Spec:
    source: str
    owner: str
    repo: str
    policy: str                    # releases | snapshot
    snapshot_base: str = ""


def _get(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "menta-ci"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def base() -> str:
    """The GitHub origin; overridable (MENTA_CI_GITHUB_BASE) so the whole flow can be rehearsed against a fake GitHub."""
    return os.environ.get("MENTA_CI_GITHUB_BASE", "https://github.com").rstrip("/")


def github_slug(url: str) -> tuple[str, str] | None:
    m = re.match(r"^(?:https?://|git@)(?:www\.)?github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", url.strip())
    if m is None and base() != "https://github.com":
        m = re.match(rf"^{re.escape(base())}/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", url.strip())
    return (m.group(1), m.group(2)) if m else None


def latest_tag(owner: str, repo: str, fetch=_get, releases_only: bool = False) -> str:
    """Highest release tag shown on the public releases page (no API token, no API rate limit); with `releases_only` False an upstream that
    only pushes tags (no GitHub releases) is read from its tags page."""
    pat = rf"/{re.escape(owner)}/{re.escape(repo)}/releases/tag/(v?\d[\d.]*)"
    tags = sorted(set(re.findall(pat, fetch(f"{base()}/{owner}/{repo}/releases"))))
    if not tags and not releases_only:
        tags = sorted(set(re.findall(rf"/{re.escape(owner)}/{re.escape(repo)}/archive/refs/tags/(v?\d[\d.]*)\.tar\.gz",
                                     fetch(f"{base()}/{owner}/{repo}/tags"))))
    if not tags:
        raise WatchError(f"no releases or tags found at github.com/{owner}/{repo}")
    best = tags[0]
    for t in tags[1:]:
        if compare_versions(t.lstrip("v"), "gt", best.lstrip("v")):
            best = t
    return best


def release_asset(owner: str, repo: str, tag: str, fetch=_get) -> tuple[str, str] | None:
    """(file prefix, extension) of the release's source tarball asset, if upstream attaches one (it then contains what the tag archive lacks)."""
    page = fetch(f"{base()}/{owner}/{repo}/releases/expanded_assets/{tag}")
    found = []
    for name in re.findall(rf"/{re.escape(owner)}/{re.escape(repo)}/releases/download/{re.escape(tag)}/([^\"'?#]+)", page):
        m = ASSET.match(name)
        if m and m.group("ver") == tag.lstrip("v"):
            found.append((EXT_RANK[m.group("ext")], m.group("prefix"), m.group("ext")))
    return (found and sorted(found)[0][1:]) or None


def render(spec: Spec, fetch=_get) -> str:
    o, r, src = spec.owner, spec.repo, spec.source
    if spec.policy == "snapshot":
        start = spec.snapshot_base or latest_tag(o, r, fetch).lstrip("v")
        return (f"version=4\n# generated from debian/menta-ci.toml (release_policy = \"snapshot\"): rolling snapshots of upstream's default branch (the commit timestamp orders several commits of one day; the leading `t` sorts above any hex hash of the old date.hash scheme)\n"
                f"opts=\"mode=git,pretty={start}+git%cd.t%ct.%h,gitmode=full\" \\\n{base()}/{o}/{r}.git HEAD\n")
    try:
        tag = latest_tag(o, r, fetch, releases_only=True)
        asset = release_asset(o, r, tag, fetch)
    except WatchError:                          # tags only, no GitHub releases: the tag archive is all there is
        asset = None
    if asset:
        prefix, ext = asset
        return ("version=4\n# generated from debian/menta-ci.toml (release_policy = \"releases\"): the release's source tarball asset\n"
                f"opts=\"downloadurlmangle=s%.*/{o}/{r}/releases/tag/(v?)([\\d.]+)$%{base()}/{o}/{r}/releases/download/$1$2/{prefix}-$2.tar.{ext}%,\\\n"
                f"filenamemangle=s%.*/{o}/{r}/releases/tag/v?([\\d.]+)$%{src}-$1.tar.{ext}%\" \\\n"
                f"{base()}/{o}/{r}/releases \\\n    .*/{o}/{r}/releases/tag/v?([\\d.]+)\n")
    return ("version=4\n# generated from debian/menta-ci.toml (release_policy = \"releases\"): upstream attaches no release asset, use the tag archive\n"
            f"opts=\"filenamemangle=s%(?:.*?)?v?(\\d[\\d.]*)\\.tar\\.gz%{src}-$1.tar.gz%\" \\\n{base()}/{o}/{r}/tags \\\n    (?:.*?/)?v?(\\d[\\d.]*)\\.tar\\.gz\n")


def _source_and_homepage(pkg_repo: Path) -> tuple[str, str]:
    from debian.deb822 import Deb822
    with (pkg_repo / "debian/control").open() as f:
        first = next(Deb822.iter_paragraphs(f))
    return first["Source"], first.get("Homepage", "")


def spec_for(pkg_repo: Path) -> Spec | None:
    """The generated-watch spec, or None when the repo carries its own debian/watch (or has no menta-ci.toml)."""
    if (pkg_repo / "debian/watch").exists() or not (pkg_repo / "debian/menta-ci.toml").exists():
        return None
    cfg = menta_toml.load(pkg_repo / "debian")
    source, homepage = _source_and_homepage(pkg_repo)
    slug = github_slug(cfg.upstream_url or homepage)
    if slug is None:
        raise WatchError(f"cannot derive a GitHub upstream from {cfg.upstream_url or homepage or 'debian/control Homepage'!r}: set upstream_url in "
                         f"debian/menta-ci.toml or keep an explicit debian/watch")
    return Spec(source, slug[0], slug[1], "snapshot" if cfg.release_policy == "snapshot" else "releases", cfg.snapshot_base)


def current_upstream_version(pkg_repo: Path) -> str:
    v = str(Changelog((pkg_repo / "debian/changelog").read_text(), max_blocks=1).version)
    return v.split(":", 1)[-1].rsplit("-", 1)[0]


def uscan_args(pkg_repo: Path, tmpdir: Path, fetch=_get) -> list[str]:
    """Extra uscan arguments: [] for a package with its own debian/watch, otherwise the generated watch."""
    spec = spec_for(pkg_repo)
    if spec is None:
        return []
    f = tmpdir / "watch"
    f.write_text(render(spec, fetch))
    return ["--watchfile", str(f), "--package", spec.source, "--upstream-version", current_upstream_version(pkg_repo)]


def fetch_tree(pkg_repo: Path, tmpdir: Path, fetch=_get) -> Path | None:
    """For *downloading*: uscan's --watchfile/--package mode never downloads, so give it a minimal package tree (generated watch + the real
    changelog head) to run in. None for a package with its own debian/watch (it is used in place)."""
    spec = spec_for(pkg_repo)
    if spec is None:
        return None
    d = tmpdir / "tree" / "debian"
    d.mkdir(parents=True)
    (d / "watch").write_text(render(spec, fetch))
    (d / "changelog").write_text((pkg_repo / "debian/changelog").read_text())
    (d / "control").write_text((pkg_repo / "debian/control").read_text())
    return tmpdir / "tree"
