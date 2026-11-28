import sys
from pathlib import Path

from menta_ci import plan

sys.path.insert(0, str(Path(__file__).parents[1] / "fixtures"))


def dehs(cur, latest, status, extra=""):
    return (f"<dehs><package>x</package><debian-uversion>{cur}</debian-uversion><upstream-version>{latest}</upstream-version>"
            f"<upstream-url>https://e/x-{latest}.tar.xz</upstream-url><status>{status}</status>{extra}</dehs>")


def test_newer_uptodate_older():
    assert plan.interpret_dehs(dehs("1.0", "1.1", "newer package available")).state == "newer"
    assert plan.interpret_dehs(dehs("1.1", "1.1", "up to date")).state == "up-to-date"
    assert plan.interpret_dehs(dehs("1.1", "1.0", "only older package available")).state == "older"


def test_garbage_version_from_a_broken_watch_is_reported_not_trusted():
    """Real defect: searchmode=plain over the GitHub releases JSON made uscan return a blob of JSON as the version."""
    blob = '1.28.2/mate-desktop-1.28.2.tar.xz"},{"url":"https://api.github.com/repos/x/releases/assets/1","id":1,"name":"x"'
    r = plan.interpret_dehs(dehs("1.29.1", blob.replace("&", "&amp;"), "only older package available"))
    assert r.state == "malformed-watch" and "debian/watch needs fixing" in r.detail and len(r.latest) <= 63


def test_uscan_errors_and_unparsable_output_are_errors_not_empty_results():
    assert plan.interpret_dehs(dehs("1", "", "", "<errors>no matching files</errors>")).state == "error"
    assert plan.interpret_dehs("not xml", rc=1, stderr="boom").state == "error"
    assert plan.interpret_dehs(dehs("1", "2", "something new")).state == "error"


def test_offline_plan_on_synthetic_repos_needs_no_orchestrator_change(tmp_path):
    import synth
    for n in ("pkg-a", "pkg-b"):
        synth.make_pkg_repo(tmp_path / n, source=n[4:])
        wf = tmp_path / n / ".github/workflows"
        wf.mkdir(parents=True)
        (wf / "build.yml").write_text(synth.conforming_workflow())
    (tmp_path / "pkg-empty").mkdir()
    (tmp_path / "pkg-b/debian/control").write_text((tmp_path / "pkg-b/debian/control").read_text().replace("debhelper-compat (= 13)", "debhelper-compat (= 13), pkgdev"))
    (tmp_path / "pkg-a/debian/control").write_text((tmp_path / "pkg-a/debian/control").read_text() + "\nPackage: pkgdev\nArchitecture: all\nDescription: t\n t\n")
    rep = plan.plan(tmp_path, ["trixie", "sid"], offline=True)
    assert set(rep["repos"]) == {"pkg-a", "pkg-b"} and list(rep["not_enrolled"]) == ["pkg-empty"]
    assert rep["graph"]["waves"] == [["a"], ["b"]] and rep["graph"]["edges"] == {"b": ["a"]}
    assert rep["targets"]["trixie"]["chain"] == ["trixie-native", "trixie-backports"] and rep["targets"]["sid"]["channel"] == "unstable"


def test_report_preamble_before_the_xml_is_ignored():
    """Regression from a real run: uscan --report prefixes 'Newest version of x on remote site is ...' lines when a newer version exists."""
    pre = "Newest version of caja on remote site is 1.29.2, local version is 1.29.1\n => Newer package available from:\n        => https://e/x\n"
    r = plan.interpret_dehs(pre + dehs("1.29.1", "1.29.2", "newer package available"))
    assert (r.state, r.latest) == ("newer", "1.29.2")


def test_git_head_watch_requires_an_explicit_snapshot_policy(tmp_path):
    import synth
    repo = synth.make_pkg_repo(tmp_path / "r")
    (repo / "debian/watch").write_text('version=4\nopts="mode=git" https://example.org/x.git HEAD\n')
    assert plan.resolve_upstream(repo).state == "needs-policy"          # implicit HEAD builds are refused


def test_menta_ci_toml_validation_and_enrollment(tmp_path):
    from menta_ci import discovery, menta_toml
    ok = 'schema_version = 1\nrelease_policy = "snapshot"\nsnapshot_reason = "upstream has no releases yet"\n[dependencies]\nforbid_backports = ["libc6"]\n'
    c = menta_toml.parse(ok)
    assert c.release_policy == "snapshot" and c.forbid_backports == {"libc6"}
    for bad in ('schema_version = 2\n', 'schema_version = 1\nunknown = 1\n',
                'schema_version = 1\nrelease_policy = "nonsense"\n', 'not toml ['):
        try:
            menta_toml.parse(bad)
            raise AssertionError(bad)
        except menta_toml.ConfigError:
            pass
    assert menta_toml.parse('schema_version = 1\nrelease_policy = "snapshot"\nsnapshot_base = "1.2"\n').snapshot_base == "1.2"   # the switch alone is enough
    ctl = "Source: foo\nSection: x\n\nPackage: foo\nArchitecture: any\nDescription: d\n d\n"
    import synth
    wf = synth.conforming_workflow()
    base = {"debian/control": ctl, "debian/watch": "version=4\n", ".github/workflows/build.yml": wf}
    assert discovery.check(discovery.Repo("pkg-x", files={**base, "debian/menta-ci.toml": ok})).enrolled
    off = discovery.check(discovery.Repo("pkg-x", files={**base, "debian/menta-ci.toml": "schema_version = 1\nenabled = false\n"}))
    assert not off.enrolled and "disabled" in off.reasons[0]
    inv = discovery.check(discovery.Repo("pkg-x", files={**base, "debian/menta-ci.toml": "schema_version = 9\n"}))
    assert not inv.enrolled and "invalid" in inv.reasons[0]
