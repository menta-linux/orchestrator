"""Synthetic packaging + install trees with arbitrary names (proves rules are generic)."""
from __future__ import annotations

from pathlib import Path

PROTO_XML = '<?xml version="1.0"?>\n<protocol name="{n}"><interface name="x" version="1"/></protocol>\n'


def make_debian(d: Path, packages: dict[str, dict], installs: dict[str, list[str]], source: str = "zz-src") -> Path:
    d.mkdir(parents=True)
    ctl = f"Source: {source}\nSection: misc\nPriority: optional\nMaintainer: T <t@example.org>\n" \
          f"Build-Depends: debhelper-compat (= 13)\nStandards-Version: 4.7.0\n"
    for name, f in packages.items():
        ctl += f"\nPackage: {name}\nArchitecture: {f.get('arch', 'all')}\nDescription: t\n t\n"
    (d / "control").write_text(ctl)
    (d / "changelog").write_text(f"{source} (1.0-1) unstable; urgency=low\n\n  * x\n\n -- T <t@example.org>  Mon, 01 Jan 2024 00:00:00 +0000\n")
    (d / "rules").write_text("#!/usr/bin/make -f\n%:\n\tdh $@\n")
    (d / "rules").chmod(0o755)
    for pkg, lines in installs.items():
        (d / f"{pkg}.install").write_text("\n".join(lines) + "\n")
    return d


def make_stage(root: Path, module: str, *, protocols=("alpha-v1", "beta-v1"), bad_xml=False, with_lib=True) -> Path:
    (root / "usr/share/pkgconfig").mkdir(parents=True)
    (root / f"usr/share/{module}").mkdir(parents=True)
    (root / f"usr/share/pkgconfig/{module}.pc").write_text(
        f"prefix=/usr\npkgdatadir=${{prefix}}/share/{module}\n\nName: {module}\nDescription: d\nVersion: 1\n")
    for p in protocols:
        (root / f"usr/share/{module}/{p}.xml").write_text(PROTO_XML.format(n=p))
    if bad_xml:
        (root / f"usr/share/{module}/broken.xml").write_text("<protocol name='x'>")
    if with_lib:
        (root / "usr/include/zz").mkdir(parents=True)
        (root / "usr/include/zz/zz.h").write_text("int zz(void);\n")
    return root


import subprocess  # noqa: E402

MULTIARCH = "usr/lib/x86_64-linux-gnu"


def make_lib_stage(root: Path, *, soname="libzzq.so.1", funcs=("zq_a",), sig="int {f}(int x)", debug=True,
                   dev_link=True, header=True, pc=True, module="zzq", plugin=False) -> Path:
    """Compile a tiny real shared library with gcc (so ELF/DWARF/abidiff behave like the real thing)."""
    lib = root / MULTIARCH
    lib.mkdir(parents=True, exist_ok=True)
    body = "\n".join(f"{sig.format(f=f)} {{ return x; }}" for f in funcs)
    decls = "\n".join(f"{sig.format(f=f)};" for f in funcs)
    c = root.parent / (root.name + ".c")
    c.write_text(f"{decls}\n{body}\n")
    real = f"{soname}.0.0"
    flags = ["-g"] if debug else ["-s"]
    subprocess.run(["gcc", *flags, "-shared", "-fPIC", f"-Wl,-soname,{soname}", "-o", str(lib / real), str(c)], check=True)
    (lib / soname).symlink_to(real)
    if dev_link:
        (lib / soname.split(".so")[0]).with_name(soname.split(".so")[0] + ".so").symlink_to(soname)
    if header:
        (root / "usr/include/zzq").mkdir(parents=True, exist_ok=True)
        (root / "usr/include/zzq/zzq.h").write_text(decls + "\n")
    if pc:
        (lib / "pkgconfig").mkdir(exist_ok=True)
        (lib / "pkgconfig" / f"{module}.pc").write_text(
            f"prefix=/usr\nlibdir=${{prefix}}/lib/x86_64-linux-gnu\nincludedir=${{prefix}}/include\n\n"
            f"Name: {module}\nDescription: d\nVersion: 1\nLibs: -L${{libdir}} -l{soname.split('.so')[0][3:]}\nCflags: -I${{includedir}}/zzq\n")
    return root


LIB_PKGS = {"libzzq1": {"arch": "any"}, "libzzq-dev": {"arch": "any"}}
LIB_INSTALLS = {"libzzq1": ["usr/lib/*/lib*.so.*"],
                "libzzq-dev": ["usr/include/", "usr/lib/*/lib*.so", "usr/lib/*/pkgconfig/"]}


def make_lib_debian(d: Path, *, dev_depends="libzzq1 (= ${binary:Version})", symbols: str | None = None, extra_ctl="") -> Path:
    make_debian(d, LIB_PKGS, LIB_INSTALLS)
    ctl = (d / "control").read_text().replace("Package: libzzq-dev\nArchitecture: any\n",
                                              f"Package: libzzq-dev\nArchitecture: any\n{'Depends: ' + dev_depends + chr(10) if dev_depends else ''}")
    (d / "control").write_text(ctl + extra_ctl)
    if symbols:
        (d / "libzzq1.symbols").write_text(symbols)
    return d


# ---------- git packaging repo + upstream tarball (for source preparation tests) ----------
import hashlib  # noqa: E402
import io  # noqa: E402
import tarfile  # noqa: E402


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=t@example.org", *args],
                          check=True, capture_output=True, text=True).stdout


def make_upstream_tarball(path: Path, name="zzsrc", version="2.0", files=None, extra_members=()) -> str:
    """Create <name>-<version>.tar.xz; returns its sha256."""
    files = files or {"hello.txt": "hello\nworld\n", "Makefile": "all:\n\ttrue\ninstall:\n\ttrue\n"}
    with tarfile.open(path, "w:xz") as tf:
        for rel, text in files.items():
            data = text.encode()
            ti = tarfile.TarInfo(f"{name}-{version}/{rel}")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for ti, data in extra_members:
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
    return hashlib.sha256(path.read_bytes()).hexdigest()


PATCH_OK = """--- a/hello.txt
+++ b/hello.txt
@@ -1,2 +1,3 @@
 hello
 world
+patched
"""


def make_pkg_repo(repo: Path, source="zzsrc", patches: dict[str, str] | None = None, changelog_version="1.0-1menta1") -> Path:
    repo.mkdir(parents=True)
    d = repo / "debian"
    (d / "source").mkdir(parents=True)
    (d / "control").write_text(f"Source: {source}\nSection: misc\nPriority: optional\nMaintainer: T <t@example.org>\n"
                               f"Build-Depends: debhelper-compat (= 13)\nStandards-Version: 4.7.0\nRules-Requires-Root: no\n\n"
                               f"Package: {source}\nArchitecture: all\nDescription: t\n t\n")
    (d / "changelog").write_text(f"{source} ({changelog_version}) unstable; urgency=low\n\n  * x\n\n -- T <t@example.org>  Mon, 01 Jan 2024 00:00:00 +0000\n")
    (d / "rules").write_text("#!/usr/bin/make -f\n%:\n\tdh $@\noverride_dh_auto_build override_dh_auto_install:\n")
    (d / "rules").chmod(0o755)
    (d / "copyright").write_text("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nCopyright: x\nLicense: MIT\n")
    (d / "source/format").write_text("3.0 (quilt)\n")
    (d / "watch").write_text("version=4\nhttps://example.org/ .*/v?(\\d\\S*)\\.tar\\.xz\n")
    if patches:
        (d / "patches").mkdir()
        (d / "patches/series").write_text("\n".join(patches) + "\n")
        for n, body in patches.items():
            (d / "patches" / n).write_text(body)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "packaging")
    return repo


def conforming_workflow(sha: str = "a" * 40) -> str:
    """The standard thin package workflow, rendered from the real template."""
    return (Path(__file__).resolve().parents[2] / "templates" / "pkg-build.yml").read_text().replace("__ORCHESTRATOR_SHA__", sha)
