import shutil
import subprocess
import tarfile

import pytest

from menta_ci import upstream


def _tar(tmp_path, meson_build, wrap):
    src = tmp_path / "p-1"
    (src / "subprojects").mkdir(parents=True)
    (src / "meson.build").write_text(meson_build)
    (src / "subprojects" / "dep.wrap").write_text(wrap)
    out = tmp_path / "p_1.orig.tar.xz"
    with tarfile.open(out, "w:xz") as tf:
        tf.add(src, arcname="p-1")
    return out


def test_a_wrap_used_only_as_a_fallback_leaves_the_tarball_alone(tmp_path):
    t = _tar(tmp_path, "project('p')\ndependency('dep', fallback: ['dep', 'dep_dep'])\n", "[wrap-git]\ndirectory = dep\nurl = /nowhere\nrevision = v1\n")
    before = t.read_bytes()
    assert upstream.vendor_subprojects(t) == t and t.read_bytes() == before


@pytest.mark.skipif(not (shutil.which("meson") and shutil.which("git")), reason="needs meson and git")
def test_an_explicit_subproject_missing_from_a_snapshot_is_vendored(tmp_path):
    repo = tmp_path / "dep-repo"
    repo.mkdir()
    (repo / "meson.build").write_text("project('dep')\n")
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    subprocess.run([*git, "tag", "v1"], check=True)
    t = _tar(tmp_path, "project('p')\nsubproject('dep')\n", f"[wrap-git]\ndirectory = dep\nurl = {repo}\nrevision = v1\n")
    out = upstream.vendor_subprojects(t)
    with tarfile.open(out) as tf:
        names = tf.getnames()
    assert "p-1/subprojects/dep/meson.build" in names and not any("/.git" in n for n in names)


def test_debhelper_compat_is_capped_only_when_higher(tmp_path):
    from menta_ci.source import cap_debhelper_compat
    c = tmp_path / "control"
    c.write_text("Build-Depends: debhelper-compat (= 14), libfoo-dev (= 14)\n")
    assert cap_debhelper_compat(c, 13) and c.read_text() == "Build-Depends: debhelper-compat (= 13), libfoo-dev (= 14)\n"
    assert not cap_debhelper_compat(c, 13) and not cap_debhelper_compat(c, 14)
