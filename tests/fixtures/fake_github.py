"""A fake GitHub on localhost for rehearsing upstream releases: releases pages, release assets, tag archives and git repositories served over HTTP.

Only the URLs the orchestrator reads are served, with the same shapes as github.com (releases page with tag links, expanded_assets, download/, tags page,
archive/refs/tags/, and a dumb-HTTP git repository for snapshots)."""
from __future__ import annotations

import functools
import hashlib
import http.server
import io
import subprocess
import tarfile
import threading
from pathlib import Path


def _tar(path: Path, top: str, files: dict[str, str], comp: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, f"w:{comp}") as tf:
        for rel, text in sorted(files.items()):
            data = text.encode()
            ti = tarfile.TarInfo(f"{top}/{rel}")
            ti.size = len(data)
            ti.mtime = 1_700_000_000
            tf.addfile(ti, io.BytesIO(data))


class FakeGitHub:
    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root))
        handler.log_message = lambda *a, **k: None
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.releases: dict[tuple[str, str], list[tuple[str, bool]]] = {}     # (owner, repo) -> [(version, has_asset)]
        self.tags: dict[tuple[str, str], list[str]] = {}

    def close(self) -> None:
        self.server.shutdown()

    # ---------------------------------------------------------------- releases (GitHub "Releases" with an optional source asset)
    def release(self, owner: str, repo: str, version: str, files: dict[str, str], asset: bool = True) -> str:
        """Publish vX.Y: always a tag archive; with `asset` also a release tarball (what upstreams that cut real releases attach)."""
        key = (owner, repo)
        d = self.root / owner / repo
        self.releases.setdefault(key, []).append((version, asset))
        self.tags.setdefault(key, []).append(version)
        _tar(d / "archive/refs/tags" / f"v{version}.tar.gz", f"{repo}-{version}", files, "gz")
        sha = ""
        if asset:
            p = d / "releases/download" / f"v{version}" / f"{repo}-{version}.tar.xz"
            _tar(p, f"{repo}-{version}", files, "xz")
            sha = hashlib.sha256(p.read_bytes()).hexdigest()
            (d / "releases/expanded_assets").mkdir(parents=True, exist_ok=True)
            (d / "releases/expanded_assets" / f"v{version}").write_text(
                f'<a href="/{owner}/{repo}/releases/download/v{version}/{repo}-{version}.tar.xz">src</a>')
        self._pages(owner, repo)
        return sha

    def tag_only(self, owner: str, repo: str, version: str, files: dict[str, str]) -> None:
        """An upstream that only pushes tags (no GitHub release at all)."""
        key = (owner, repo)
        self.tags.setdefault(key, []).append(version)
        _tar(self.root / owner / repo / "archive/refs/tags" / f"v{version}.tar.gz", f"{repo}-{version}", files, "gz")
        self._pages(owner, repo)

    def _pages(self, owner: str, repo: str) -> None:
        d = self.root / owner / repo
        rel = "".join(f'<a href="/{owner}/{repo}/releases/tag/v{v}">v{v}</a>\n' for v, _ in self.releases.get((owner, repo), []))
        (d / "releases").mkdir(parents=True, exist_ok=True)
        (d / "releases/index.html").write_text(f"<html><body>{rel}</body></html>")
        tags = "".join(f'<a href="/{owner}/{repo}/archive/refs/tags/v{v}.tar.gz">v{v}</a>\n' for v in self.tags.get((owner, repo), []))
        (d / "tags").write_text(f"<html><body>{tags}</body></html>")

    # ---------------------------------------------------------------- a git repository for snapshot-following packages
    def git_repo(self, owner: str, repo: str) -> "GitUpstream":
        return GitUpstream(self.root / owner / f"{repo}.git", self.root / "_work" / owner / repo)


class GitUpstream:
    def __init__(self, bare: Path, work: Path):
        self.bare, self.work = bare, work
        bare.parent.mkdir(parents=True, exist_ok=True)
        work.mkdir(parents=True, exist_ok=True)
        self._g(work, "init", "-q", "-b", "main")
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)

    @staticmethod
    def _g(cwd, *a):
        return subprocess.run(["git", "-C", str(cwd), "-c", "user.name=U", "-c", "user.email=u@e.x", *a], check=True, capture_output=True, text=True).stdout

    def commit(self, files: dict[str, str], date: str) -> str:
        for rel, text in files.items():
            (self.work / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.work / rel).write_text(text)
        self._g(self.work, "add", "-A")
        env = {"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
        subprocess.run(["git", "-C", str(self.work), "-c", "user.name=U", "-c", "user.email=u@e.x", "commit", "-q", "-m", f"change {date}"], check=True,
                       env={**__import__("os").environ, **env})
        self._g(self.work, "push", "-q", str(self.bare), "main")
        subprocess.run(["git", "-C", str(self.bare), "update-server-info"], check=True)
        return self._g(self.work, "rev-parse", "HEAD").strip()
