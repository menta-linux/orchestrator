"""Mirror of authorized sources: the exact bytes a candidate was validated with, kept as an immutable-by-digest release asset so the worker builds
from them even if the upstream origin later serves a differently compressed (or removed) copy."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Callable


def gh_mirror(repo: str, runner=subprocess.run) -> Callable[[Path, str], str]:
    """Release `src-<sha16>` of `repo` holds `<sha256><ext>`; needs GH_TOKEN (MENTA_CI_MIRROR_TOKEN) with contents write on `repo` only."""
    def mirror(tarball: Path, sha: str) -> str:
        ext = "".join(tarball.suffixes[-2:]) if ".tar" in tarball.suffixes else tarball.suffix
        name, tag = f"{sha}{ext}", f"src-{sha[:16]}"
        env = {**os.environ, "GH_TOKEN": os.environ.get("MENTA_CI_MIRROR_TOKEN", os.environ.get("GH_TOKEN", ""))}
        staged = tarball.parent / name
        if staged != tarball:
            staged.write_bytes(tarball.read_bytes())
        have = runner(["gh", "release", "view", tag, "-R", repo], capture_output=True, text=True, env=env)
        if have.returncode != 0:
            p = runner(["gh", "release", "create", tag, "-R", repo, "--title", tag, "--notes", "Authorized upstream source, kept by digest.", str(staged)],
                       capture_output=True, text=True, env=env)
        else:
            p = runner(["gh", "release", "upload", tag, "-R", repo, "--clobber", str(staged)], capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip()[-200:])
        return f"https://github.com/{repo}/releases/download/{tag}/{name}"
    return mirror


def gh_publish_authorization(repo: str, runner=subprocess.run) -> Callable[[dict], str]:
    """Signed authorization records as assets of the rolling release `authorizations` of `repo`: <authorization_id>.json. The worker verifies the
    signature, so the host is not trusted; it only has to be readable over https. Returns the base URL (MENTA_CI_AUTH_BASE_URL)."""
    def publish(record: dict) -> str:
        import json
        import tempfile
        env = {**os.environ, "GH_TOKEN": os.environ.get("MENTA_CI_MIRROR_TOKEN", os.environ.get("GH_TOKEN", ""))}
        name = f"{record['authorization_id']}.json"
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / name
            f.write_text(json.dumps(record, sort_keys=True))
            have = runner(["gh", "release", "view", "authorizations", "-R", repo], capture_output=True, text=True, env=env)
            if have.returncode != 0:
                p = runner(["gh", "release", "create", "authorizations", "-R", repo, "--title", "authorizations", "--notes",
                            "Signed build authorizations (verified by signature, not by where they are hosted).", str(f)], capture_output=True, text=True, env=env)
            else:
                p = runner(["gh", "release", "upload", "authorizations", "-R", repo, "--clobber", str(f)], capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip()[-200:])
        return f"https://github.com/{repo}/releases/download/authorizations"
    return publish
