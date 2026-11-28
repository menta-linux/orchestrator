import json
from pathlib import Path
from types import SimpleNamespace

from menta_ci import status_page as sp
from menta_ci.artifacts_layer import ArtifactStore


def test_behind_compares_upstream_with_menta_upstream_part():
    assert sp.behind("1.29.1-1menta2~deb13", "1.29.3")
    assert not sp.behind("1.29.3-1menta1", "1.29.3")
    assert not sp.behind("1.28.1+git20261119.57488bf-1menta1~deb13", "1.28.1")   # a snapshot after the release is not behind it
    assert not sp.behind(None, "1.0") and not sp.behind("1.0-1", None)


def test_debian_versions_picks_highest_per_source():
    snap = SimpleNamespace(suites={"trixie": SimpleNamespace(
        meta={"libfoo1": ("optional", False, "foo"), "foo-bin": ("optional", False, "foo"), "other": ("optional", False, "other")},
        index={("libfoo1", "amd64"): {"1.0-1"}, ("foo-bin", "amd64"): {"1.1-1", "1.0-1"}, ("other", "amd64"): {"9"}})})
    assert sp.debian_versions(snap, "trixie", {"foo"}) == {"foo": "1.1-1"}


def test_rows_and_html_are_escaped_and_mark_missing_values():
    rows = sp.build_rows({"p": {"staging": "1.0-1menta1"}}, {"p": "0.9-1"}, {}, {"p": "1.2"}, ["p", "<x>"])
    page = sp.render(rows, "now", 3)
    assert "&lt;x&gt;" in page and "<x>" not in page and 'class="newer"' in page and "&ndash;" in page
    assert [(r["source"], r["upstream_newer"]) for r in rows] == [("<x>", False), ("p", True)]


def test_menta_versions_from_real_artifact_layout(tmp_path):
    ArtifactStore(tmp_path)
    assert sp.menta_versions(tmp_path) == {}


def test_binnmu_suffix_is_not_part_of_the_source_version():
    snap = SimpleNamespace(suites={"s": SimpleNamespace(meta={"b": ("optional", False, "foo")}, index={("b", "amd64"): {"1.0-1+b3"}})})
    assert sp.debian_versions(snap, "s", {"foo"}) == {"foo": "1.0-1"}
