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


def test_abi002_names_every_library_of_the_package_like_dh_makeshlibs(tmp_path):
    """A plugin library in a subdirectory (atril's backends) is part of the package's symbols file: the check must pass -e for it."""
    import shutil
    import subprocess
    from menta_ci.ownership import Ownership
    from menta_ci.validators import abi_rules
    if not (shutil.which("gcc") and shutil.which("dpkg-gensymbols")):
        import pytest
        pytest.skip("needs gcc and dpkg-gensymbols")
    src = tmp_path / "src"
    pay = src / "debian/libplug1/usr/lib/x86_64-linux-gnu"
    (pay / "plug").mkdir(parents=True)
    (tmp_path / "a.c").write_text("int a_fn(void){return 1;}\n")
    (tmp_path / "b.c").write_text("int b_fn(void){return 2;}\n")
    subprocess.run(["gcc", "-shared", "-fPIC", "-Wl,-soname,libplug.so.1", "-o", str(pay / "libplug.so.1.0.0"), str(tmp_path / "a.c")], check=True)
    (pay / "libplug.so.1").symlink_to("libplug.so.1.0.0")
    subprocess.run(["gcc", "-shared", "-fPIC", "-Wl,-soname,libbackend.so", "-o", str(pay / "plug/libbackend.so"), str(tmp_path / "b.c")], check=True)
    (src / "debian").mkdir(exist_ok=True)
    (src / "debian/changelog").write_text("p (1.0-1) unstable; urgency=low\n\n  * x\n\n -- A <a@b.c>  Mon, 01 Jan 2024 00:00:00 +0000\n")
    (src / "debian/rules").write_text("#!/usr/bin/make -f\nexport DPKG_GENSYMBOLS_CHECK_LEVEL = 4\n")
    (src / "debian/control").write_text("Source: p\n\nPackage: libplug1\nArchitecture: any\nDescription: x\n x\n")
    (src / "debian/libplug1.symbols").write_text("libplug.so.1 libplug1 #MINVER#\n a_fn@Base 1.0\nlibbackend.so libplug1 #MINVER#\n b_fn@Base 1.0\n")
    own = Ownership.__new__(Ownership)
    own.root = src
    res = abi_rules.abi002_symbols(own, "t", "r")
    assert [r.status for r in res] == ["PASS"], [(r.status, r.actual) for r in res]
