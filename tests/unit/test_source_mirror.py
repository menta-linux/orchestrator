import gzip
import io
import tarfile
from pathlib import Path

from menta_ci.candidate import content_digest, sha256_file
from menta_ci.mirror import gh_mirror
from menta_ci.store import Store


def make_gz(path: Path, content: str, level: int, mtime: int) -> Path:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        data = content.encode()
        ti = tarfile.TarInfo("p-1/a.txt")
        ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
    with gzip.GzipFile(filename="", mode="wb", fileobj=path.open("wb"), compresslevel=level, mtime=mtime) as g:
        g.write(raw.getvalue())
    return path


def test_recompressed_identical_content_has_the_same_content_digest_but_different_bytes(tmp_path):
    a = make_gz(tmp_path / "a.tar.gz", "same\n", 1, 0)
    b = make_gz(tmp_path / "b.tar.gz", "same\n", 9, 12345)
    assert sha256_file(a) != sha256_file(b) and content_digest(a) == content_digest(b)
    assert content_digest(make_gz(tmp_path / "c.tar.gz", "other\n", 1, 0)) != content_digest(a)


def test_github_regenerating_a_tag_archive_is_not_tampering_but_changed_content_is(tmp_path):
    store = Store(tmp_path / "s")
    a, b = make_gz(tmp_path / "a.tar.gz", "same\n", 1, 0), make_gz(tmp_path / "b.tar.gz", "same\n", 9, 99)
    assert store.note_source("p", "1.0", content_digest(a)) == (True, content_digest(a))
    assert store.note_source("p", "1.0", content_digest(b))[0] is True
    assert store.note_source("p", "1.0", content_digest(make_gz(tmp_path / "c.tar.gz", "evil\n", 1, 0)))[0] is False


def test_the_mirror_keeps_the_exact_bytes_under_their_digest(tmp_path):
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        return type("P", (), {"returncode": 1 if cmd[2] == "view" else 0, "stderr": ""})()
    f = make_gz(tmp_path / "p_1.0.orig.tar.gz", "x\n", 6, 0)
    sha = sha256_file(f)
    url = gh_mirror("o/orch", runner)(f, sha)
    assert url == f"https://github.com/o/orch/releases/download/src-{sha[:16]}/{sha}.tar.gz"
    assert calls[1][:3] == ["gh", "release", "create"] and (tmp_path / f"{sha}.tar.gz").read_bytes() == f.read_bytes()


def test_authorizations_are_published_as_assets_of_one_rolling_release(tmp_path):
    from menta_ci.mirror import gh_publish_authorization
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        return type("P", (), {"returncode": 1 if cmd[2] == "view" else 0, "stderr": ""})()
    base = gh_publish_authorization("o/orch", runner)({"authorization_id": "ab" * 32, "body": {}})
    assert base == "https://github.com/o/orch/releases/download/authorizations"
    assert calls[1][:4] == ["gh", "release", "create", "authorizations"] and calls[1][-1].endswith(("ab" * 32) + ".json")


def test_timestamps_owners_and_compression_do_not_change_the_content_digest(tmp_path):
    import tarfile

    def make(path, mtime, uid, level):
        with tarfile.open(path, "w:gz", compresslevel=level) as t:
            for name, data in (("p-1/b.txt", b"two\n"), ("p-1/a.txt", b"one\n")):
                ti = tarfile.TarInfo(name)
                ti.size, ti.mtime, ti.uid, ti.uname, ti.mode = len(data), mtime, uid, "u%d" % uid, 0o644
                t.addfile(ti, io.BytesIO(data))
        return path
    a, b = make(tmp_path / "a.tar.gz", 1, 0, 1), make(tmp_path / "b.tar.gz", 99999, 1000, 9)
    assert sha256_file(a) != sha256_file(b) and content_digest(a) == content_digest(b)
    c = tmp_path / "c.tar.gz"
    with tarfile.open(c, "w:gz") as t:
        data = b"one\n"
        ti = tarfile.TarInfo("p-1/a.txt"); ti.size = len(data); ti.mode = 0o755
        t.addfile(ti, io.BytesIO(data))
    assert content_digest(c) != content_digest(a)                 # content or mode changes ARE seen
