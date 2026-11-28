"""The one switch: release_policy in debian/menta-ci.toml generates the uscan watch; nothing package-specific."""
import pytest

from menta_ci import upstream_watch as uw

REL = '<a href="/own/proj/releases/tag/v1.2.0">x</a><a href="/own/proj/releases/tag/v1.10.0">y</a><a href="/own/proj/releases/tag/v1.9.1">z</a><a href="/other/x/releases/tag/v9.9">n</a>'
ASSETS = '<a href="/own/proj/releases/download/v1.10.0/proj-1.10.0.tar.xz">a</a><a href="/own/proj/releases/download/v1.10.0/proj-1.10.0.tar.xz.sha256sum">b</a><a href="/own/proj/releases/download/v1.10.0/proj-1.10.0.tar.gz">c</a>'


def fake(assets=ASSETS, releases=REL):
    return lambda url: assets if "expanded_assets" in url else releases


def test_latest_tag_compares_versions_not_strings_and_ignores_other_repos():
    assert uw.latest_tag("own", "proj", fake()) == "v1.10.0"


def test_release_asset_is_preferred_and_xz_beats_gz():
    assert uw.release_asset("own", "proj", "v1.10.0", fake()) == ("proj", "xz")
    assert uw.release_asset("own", "proj", "v1.10.0", fake(assets="")) is None


def test_releases_policy_uses_the_asset_when_upstream_attaches_one():
    w = uw.render(uw.Spec("proj-src", "own", "proj", "releases"), fake())
    assert "releases/download/$1$2/proj-$2.tar.xz" in w and "proj-src-$1.tar.xz" in w and w.startswith("version=4")


def test_releases_policy_falls_back_to_the_tag_archive():
    w = uw.render(uw.Spec("proj", "own", "proj", "releases"), fake(assets=""))
    assert "github.com/own/proj/tags" in w and "mode=git" not in w


def test_snapshot_policy_rolls_on_upstream_head_with_an_explicit_or_derived_base():
    assert "pretty=3.1+git%cd.t%ct.%h" in uw.render(uw.Spec("p", "own", "proj", "snapshot", "3.1"), fake())
    w = uw.render(uw.Spec("p", "own", "proj", "snapshot"), fake())
    assert "pretty=1.10.0+git%cd.t%ct.%h" in w and "https://github.com/own/proj.git HEAD" in w


def test_github_slug_forms():
    assert uw.github_slug("https://github.com/a/b") == ("a", "b") and uw.github_slug("git@github.com:a/b.git") == ("a", "b")
    assert uw.github_slug("https://gitlab.com/a/b") is None


def _repo(tmp_path, toml, homepage="https://github.com/own/proj", watch=None):
    d = tmp_path / "debian"
    d.mkdir()
    (d / "control").write_text(f"Source: proj-src\nHomepage: {homepage}\n\nPackage: x\nArchitecture: any\n")
    (d / "changelog").write_text("proj-src (1.9.1-1menta1) unstable; urgency=medium\n\n  * x\n\n -- A <a@b.c>  Mon, 01 Jan 2024 00:00:00 +0000\n")
    if toml is not None:
        (d / "menta-ci.toml").write_text(toml)
    if watch:
        (d / "watch").write_text(watch)
    return tmp_path


def test_spec_comes_from_the_toml_switch_and_homepage(tmp_path):
    s = uw.spec_for(_repo(tmp_path, 'schema_version = 1\nrelease_policy = "snapshot"\nsnapshot_base = "1.9.1"\n'))
    assert (s.source, s.owner, s.repo, s.policy, s.snapshot_base) == ("proj-src", "own", "proj", "snapshot", "1.9.1")


def test_default_policy_is_releases(tmp_path):
    assert uw.spec_for(_repo(tmp_path, "schema_version = 1\n")).policy == "releases"


def test_an_explicit_watch_file_wins(tmp_path):
    assert uw.spec_for(_repo(tmp_path, "schema_version = 1\n", watch="version=4\n")) is None


def test_non_github_upstream_needs_an_explicit_watch_or_url(tmp_path):
    with pytest.raises(uw.WatchError, match="upstream_url"):
        uw.spec_for(_repo(tmp_path, "schema_version = 1\n", homepage="https://gitlab.com/a/b"))


def test_uscan_args_point_at_a_generated_watch(tmp_path):
    (tmp_path / "r").mkdir()
    repo = _repo(tmp_path / "r", "schema_version = 1\n")
    out = tmp_path / "t"
    out.mkdir()
    args = uw.uscan_args(repo, out, fake())
    assert args[:1] == ["--watchfile"] and args[2:] == ["--package", "proj-src", "--upstream-version", "1.9.1"] and (out / "watch").read_text().startswith("version=4")


def test_tags_only_upstream_falls_back_to_the_tag_archive_and_a_tag_derived_snapshot_base():
    tags = '<a href="/own/proj/archive/refs/tags/v0.9.tar.gz">a</a><a href="/own/proj/archive/refs/tags/v0.10.tar.gz">b</a>'
    f = lambda url: tags if url.endswith("/tags") else "<html></html>"
    assert "github.com/own/proj/tags" in uw.render(uw.Spec("proj", "own", "proj", "releases"), f)
    assert "pretty=0.10+git%cd.t%ct" in uw.render(uw.Spec("proj", "own", "proj", "snapshot"), f)


def test_fetch_tree_has_the_generated_watch_and_the_real_changelog(tmp_path):
    (tmp_path / "r").mkdir()
    repo = _repo(tmp_path / "r", "schema_version = 1\n")
    out = tmp_path / "t"
    out.mkdir()
    tree = uw.fetch_tree(repo, out, fake())
    assert (tree / "debian/watch").read_text().startswith("version=4") and "proj-src (1.9.1-1menta1)" in (tree / "debian/changelog").read_text()
    (tmp_path / "e").mkdir()
    assert uw.fetch_tree(_repo(tmp_path / "e", "schema_version = 1\n", watch="version=4\n"), out) is None


def test_same_day_snapshots_sort_by_commit_time_and_above_the_older_hash_scheme():
    from menta_ci.debian import compare_versions
    older_scheme = "1.29.1+git20261128.b690340d-1menta1"
    newer_same_day = "1.29.1+git20261128.t1795874695.371d0247-1menta1"
    later_same_day = "1.29.1+git20261128.t1795880000.00aa0000-1menta1"          # a smaller hash must not matter
    assert compare_versions(newer_same_day, "gt", older_scheme) and compare_versions(later_same_day, "gt", newer_same_day)
    assert compare_versions("1.29.1+git20261129.t1.aaaaaaaa-1", "gt", later_same_day)
