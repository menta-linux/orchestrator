from menta_ci import pcfile

PC = """prefix=/usr
libdir=${prefix}/lib/x86_64-linux-gnu
includedir=${prefix}/include
protocols=${pcfiledir}/../wayland/p

Name: x
Requires: gtk+-3.0 >= 3.24, not-installed-anywhere
Libs: -L${libdir} -lx
Libs.private: -lm
Cflags: -I${includedir}/x -DFOO=1
"""


def test_a_module_is_read_from_its_own_file_even_when_its_requires_are_not_installed_on_the_host(tmp_path):
    f = tmp_path / "usr/lib/x86_64-linux-gnu/pkgconfig/x.pc"
    f.parent.mkdir(parents=True)
    f.write_text(PC)
    p = pcfile.parse(f, tmp_path)
    assert p.flags("Cflags") == ["-I/usr/include/x", "-DFOO=1"]
    assert p.flags("Libs") == ["-L/usr/lib/x86_64-linux-gnu", "-lx"]            # Libs.private is not part of the public interface
    assert p.expanded_variables()["protocols"] == "/usr/lib/x86_64-linux-gnu/pkgconfig/../wayland/p"
