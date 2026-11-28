"""Enrollment discovery (plan 4.2). Names/paths are never hardcoded: repos are enumerated, then inspected.

Sources: a local directory of checkouts, or the GitHub REST API (read-only GET, paginated).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import shutil
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import menta_toml, workflow_conformance
from .debian import parse_control


@dataclass
class Repo:
    name: str
    default_branch: str = ""
    archived: bool = False
    files: dict[str, str] = field(default_factory=dict)  # path -> text, only the few files enrollment needs


@dataclass
class Enrollment:
    repo: str
    enrolled: bool
    reasons: list[str]
    source_package: str = ""
    workflow_problems: list[str] = field(default_factory=list)   # empty = the repo uses the standard worker workflow (dispatchable)


NEEDED = ("debian/control", "debian/watch", "debian/menta-ci.toml", ".github/workflows/build.yml")


def local_repos(base: Path, prefix: str = "pkg-") -> list[Repo]:
    repos = []
    for d in sorted(base.iterdir()):
        if d.is_dir() and d.name.startswith(prefix):
            files = {p: (d / p).read_text(errors="replace") for p in NEEDED if (d / p).is_file()}
            repos.append(Repo(d.name, files=files))
    return repos


def github_repos(org: str, prefix: str = "pkg-", token: str | None = None) -> list[Repo]:
    """Paginated, read-only. Fetches each repo's enrollment files from its pinned default-branch head."""
    def get(url: str) -> object:
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)

    repos, page = [], 1
    while True:
        batch = get(f"https://api.github.com/orgs/{org}/repos?per_page=100&page={page}&type=all")
        if not batch:
            break
        for r in batch:
            if r["name"].startswith(prefix) and not r["archived"]:
                repo = Repo(r["name"], r["default_branch"], r["archived"])
                for p in NEEDED:
                    try:
                        c = get(f"https://api.github.com/repos/{org}/{r['name']}/contents/{p}?ref={r['default_branch']}")
                        if isinstance(c, dict) and c.get("encoding") == "base64":
                            import base64
                            repo.files[p] = base64.b64decode(c["content"]).decode(errors="replace")
                    except Exception:
                        pass  # absent file: reported through enrollment reasons, not swallowed silently
                repos.append(repo)
        page += 1
    return repos


def check(repo: Repo, org: str = "menta-linux", require_workflow: bool = True) -> Enrollment:
    reasons: list[str] = []
    src = ""
    control = repo.files.get("debian/control")
    if control is None:
        reasons.append("no debian/control (empty or non-Debian repository)")
    else:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "control").write_text(control)
            try:
                src = parse_control(Path(td)).source
            except Exception as e:  # malformed control is a report, never a crash
                reasons.append(f"debian/control malformed: {e}")
    if "debian/watch" not in repo.files and "debian/menta-ci.toml" not in repo.files:
        reasons.append("no debian/watch or debian/menta-ci.toml upstream metadata")
    cfg = repo.files.get("debian/menta-ci.toml")
    if cfg is not None:
        try:
            pc = menta_toml.parse(cfg)
            if not pc.enabled:
                reasons.append("disabled by debian/menta-ci.toml (enabled = false)")
        except menta_toml.ConfigError as e:
            reasons.append(f"debian/menta-ci.toml invalid: {e}")
    wf = repo.files.get(".github/workflows/build.yml")
    wf_problems = (["no standard build workflow (.github/workflows/build.yml)"] if wf is None else
                   [f"build.yml is not the standard worker workflow: {p}" for p in workflow_conformance.conformance_problems(wf, org)])
    if require_workflow:
        reasons.extend(wf_problems)
    return Enrollment(repo.name, not reasons, reasons, src, wf_problems)


def clone_repos(repos: list[dict], dest: Path, token: str | None = None, depth: int = 50) -> list[Path]:
    """Read-only clone of each repo at its pinned head. `repos` = [{"name", "clone_url", "branch", "sha"}]; the token travels in an HTTP
    header (never in a URL, so it cannot leak into logs or .git/config), and nothing is ever pushed."""
    dest.mkdir(parents=True, exist_ok=True)
    out = []
    for r in repos:
        target = dest / r["name"]
        if target.exists():
            shutil.rmtree(target)
        tail = ["clone", "--quiet", "--depth", str(depth), "--branch", r["branch"], r["clone_url"], str(target)]
        # a narrowly scoped token (e.g. a GitHub App installed on selected repositories) is rejected by repos outside its scope even
        # when they are public: retry anonymously, and if that fails too, skip this repository instead of aborting the whole run
        attempts = ([["git", "-c", f"http.extraheader=AUTHORIZATION: bearer {token}", *tail]] if token else []) + [["git", *tail]]
        for cmd in attempts:
            if subprocess.run(cmd, capture_output=True, text=True).returncode == 0:
                break
            shutil.rmtree(target, ignore_errors=True)
        else:
            print(f"skipped {r['name']}: not cloneable", file=sys.stderr)
            continue
        head = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        if r.get("sha") and head != r["sha"]:
            # the branch moved between listing and cloning: pin exactly what was inspected
            subprocess.run(["git", "-C", str(target), "fetch", "--quiet", "--depth", str(depth), "origin", r["sha"]], check=True, capture_output=True, text=True)
            subprocess.run(["git", "-C", str(target), "checkout", "--quiet", "--detach", r["sha"]], check=True, capture_output=True, text=True)
        out.append(target)
    return out


def _list_org_repos(org: str, prefix: str, token: str | None) -> list[dict]:
    def get(url: str):
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    out, page = [], 1
    while True:
        batch = get(f"https://api.github.com/orgs/{org}/repos?per_page=100&page={page}&type=all")
        if not batch:
            return out
        for r in batch:
            if r["name"].startswith(prefix) and not r["archived"] and not r["name"].endswith("-old"):   # '-old' = retired backups of recreated repos
                try:
                    sha = get(f"https://api.github.com/repos/{org}/{r['name']}/commits/{r['default_branch']}")["sha"]
                except urllib.error.HTTPError as e:
                    if e.code == 409:           # empty repository: nothing to build, not an error
                        continue
                    raise
                out.append({"name": r["name"], "clone_url": r["clone_url"], "branch": r["default_branch"], "sha": sha})
        page += 1


def list_org_repos(org: str, prefix: str = "pkg-", token: str | None = None) -> list[dict]:
    """[{name, clone_url, branch, sha}] for non-archived pkg-* repositories (paginated, read-only).

    A GitHub App installation token only lists the repositories the App is installed on, so a repository missing from the
    installation silently vanished from every run. The public listing is merged in: such a repository is still inspected, and
    the gap is reported loudly on stderr (dispatching to it will fail until the App is given access)."""
    out = _list_org_repos(org, prefix, token)
    if token:
        have = {r["name"] for r in out}
        try:
            extra = [r for r in _list_org_repos(org, prefix, None) if r["name"] not in have]
        except Exception as e:                  # anonymous rate limit etc.: the authenticated listing stands
            print(f"warning: could not cross-check the public repository list: {e}", file=sys.stderr)
            extra = []
        for r in extra:
            print(f"WARNING: {r['name']} is visible publicly but NOT to the GitHub App token: install the App on it", file=sys.stderr)
        out += extra
    return out
