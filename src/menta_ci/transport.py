"""Cross-repository dispatch transports (plan 7). The orchestrator only talks to this interface.

* MockTransport      - in-memory, scriptable failures (lost responses, duplicate runs, expired artifacts ...): unit tests.
* LocalWorkerTransport - runs the real worker in an isolated subprocess/workspace: end-to-end tests without any remote.
* GitHubTransport    - REST via a narrowly scoped App token; refuses to act unless allow_remote=True (never used in this phase).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol


@dataclass
class Run:
    run_id: str
    name: str
    status: str                 # queued | in_progress | completed
    conclusion: str = ""        # success | failure | cancelled | timed_out | ""
    created: str = ""
    head_sha: str = ""


@dataclass
class Artifact:
    artifact_id: str
    name: str
    expired: bool = False


class _DropAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """GitHub answers an artifact download with a redirect to a signed storage URL; sending our token along makes that host answer 401."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


_OPENER = urllib.request.build_opener(_DropAuthOnCrossHostRedirect)


class TransportError(Exception):
    pass


class Transport(Protocol):
    name: str
    def dispatch(self, repo: str, workflow: str, ref: str, inputs: dict, run_name: str) -> str | None: ...
    def find_runs(self, repo: str, workflow: str, run_name: str) -> list[Run]: ...
    def list_artifacts(self, repo: str, run_id: str) -> list[Artifact]: ...
    def download_artifact(self, repo: str, artifact: Artifact, dest: Path) -> Path: ...


# ------------------------------------------------------------------------------------------------ mock
class MockTransport:
    """Deterministic simulation. `worker(repo, inputs, outdir) -> conclusion` produces the artifact directory for a run."""
    name = "mock"

    def __init__(self, worker: Callable[[str, dict, Path], str] | None = None, workdir: Path | None = None, *, lose_response: bool = False,
                 fail_dispatch: bool = False, auto_complete: bool = True, page_size: int = 2,
                 base_time: str = "2026-12-01T09:00:00Z"):
        self.worker, self.workdir = worker, workdir
        self.lose_response, self.fail_dispatch, self.auto_complete, self.page_size = lose_response, fail_dispatch, auto_complete, page_size
        self.base_time = base_time
        self.runs: dict[str, dict] = {}
        self.dispatch_log: list[dict] = []
        self.n = 0
        self.find_calls = 0

    def _stamp(self) -> str:
        import datetime as dt
        return (dt.datetime.strptime(self.base_time, "%Y-%m-%dT%H:%M:%SZ") + dt.timedelta(seconds=self.n)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def dispatch(self, repo, workflow, ref, inputs, run_name):
        self.dispatch_log.append({"repo": repo, "workflow": workflow, "ref": ref, "inputs": dict(inputs), "run_name": run_name})
        if self.fail_dispatch:
            raise TransportError("HTTP 422: workflow does not have 'workflow_dispatch' trigger")
        self.n += 1
        rid = f"run-{self.n}"
        out = (self.workdir or Path(".")) / rid
        out.mkdir(parents=True, exist_ok=True)
        concl = self.worker(repo, inputs, out) if (self.worker and self.auto_complete) else ""
        self.runs[rid] = {"repo": repo, "workflow": workflow, "name": run_name, "status": "completed" if self.auto_complete else "in_progress",
                          "conclusion": concl, "dir": out, "created": self._stamp(), "expired": False}
        return None if self.lose_response else rid          # a dispatch response is not proof a run exists (and rarely carries an id)

    def inject_run(self, repo, workflow, run_name, source_dir: Path, conclusion="success", status="completed"):
        """A run the orchestrator did not create (duplicate/stale/foreign)."""
        self.n += 1
        rid = f"run-{self.n}"
        self.runs[rid] = {"repo": repo, "workflow": workflow, "name": run_name, "status": status, "conclusion": conclusion, "dir": source_dir,
                          "created": self._stamp(), "expired": False}
        return rid

    def complete(self, rid, conclusion="success"):
        self.runs[rid].update(status="completed", conclusion=conclusion)

    def find_runs(self, repo, workflow, run_name):
        self.find_calls += 1
        matching = sorted((r for r in self.runs.items() if r[1]["repo"] == repo and r[1]["workflow"] == workflow and r[1]["name"] == run_name),
                          key=lambda kv: kv[1]["created"])
        out = []
        for i in range(0, len(matching), self.page_size):          # paginated: callers must walk every page
            out += [Run(rid, r["name"], r["status"], r["conclusion"], r["created"]) for rid, r in matching[i:i + self.page_size]]
        return out

    def list_artifacts(self, repo, run_id):
        r = self.runs[run_id]
        if not any(r["dir"].iterdir()):
            return []
        return [Artifact(run_id, "build-" + r["name"].split()[-1].split(":")[-1][:16], r["expired"])]

    def download_artifact(self, repo, artifact, dest):
        r = self.runs[artifact.artifact_id]
        if r["expired"] or artifact.expired:
            raise TransportError("artifact expired")
        shutil.copytree(r["dir"], dest, dirs_exist_ok=True)
        return dest


# ------------------------------------------------------------------------------------------------ local isolated worker
class LocalWorkerTransport(MockTransport):
    """Runs the real `menta-ci-worker` in a subprocess with a clean environment against a local checkout: isolated test infrastructure."""
    name = "local-worker"

    def __init__(self, checkouts: dict[str, Path], public_key: Path, auth_dir: Path, workdir: Path, policy_dir: Path, source_files: dict[str, Path],
                 pool_dir: Path | None = None, **kw):
        super().__init__(None, workdir, **kw)
        self.checkouts, self.public_key, self.auth_dir, self.policy_dir, self.source_files, self.pool_dir = checkouts, public_key, auth_dir, policy_dir, source_files, pool_dir

    def _stamp(self) -> str:                       # real worker, real clock
        import datetime as dt
        return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def dispatch(self, repo, workflow, ref, inputs, run_name):
        self.dispatch_log.append({"repo": repo, "workflow": workflow, "ref": ref, "inputs": dict(inputs), "run_name": run_name})
        if self.fail_dispatch:
            raise TransportError("HTTP 422")
        self.n += 1
        rid = f"run-{self.n}"
        out = self.workdir / rid / "artifact"
        out.mkdir(parents=True)
        cmd = [sys.executable, "-m", "menta_ci.worker", "--authorization", str(self.auth_dir / f"{inputs['authorization_id']}.json"),
               "--public-key", str(self.public_key), "--checkout", str(self.checkouts[repo]), "--repository", repo, "--workflow", workflow,
               "--out", str(out), "--workdir", str(self.workdir / rid / "work"), "--policy-dir", str(self.policy_dir),
               "--source-file", str(self.source_files(inputs) if callable(self.source_files) else self.source_files[inputs["candidate_id"]])]
        if self.pool_dir:
            cmd += ["--pool-dir", str(self.pool_dir)]
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "PYTHONPATH") if k in os.environ}          # no secrets reach the worker
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        (self.workdir / rid / "worker.log").write_text(p.stdout + p.stderr)
        self.runs[rid] = {"repo": repo, "workflow": workflow, "name": run_name, "status": "completed",
                          "conclusion": "success" if p.returncode in (0, 1) else "failure", "dir": out,
                          "created": self._stamp(), "expired": False, "rc": p.returncode}
        return None if self.lose_response else rid


# ------------------------------------------------------------------------------------------------ GitHub
class GitHubTransport:
    """REST client for Actions dispatch/reconcile. Pagination is followed to the end; the dispatch call returns no run id (204)."""
    name = "github"
    API = "https://api.github.com"

    def __init__(self, token: str, *, allow_remote: bool = False, request: Callable[..., tuple[int, dict | bytes]] | None = None, page_limit: int = 20):
        if not allow_remote:
            raise TransportError("remote dispatch is disabled: pass allow_remote=True (explicit owner authorization required)")
        self._token, self._request, self.page_limit = token, request or self._http, page_limit

    def _http(self, method: str, url: str, body: dict | None = None, raw: bool = False):
        req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
                                              "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "menta-ci"})
        try:
            with _OPENER.open(req, timeout=60) as r:
                data = r.read()
                return r.status, (data if raw or not data else json.loads(data))
        except urllib.error.HTTPError as e:
            return e.code, {"message": e.read().decode(errors="replace")[:300]}

    def _default_ref(self, repo: str) -> str:
        st, body = self._request("GET", f"{self.API}/repos/{repo}")
        if st != 200 or "default_branch" not in body:
            raise TransportError(f"cannot read the default branch of {repo}: HTTP {st}")
        return f"refs/heads/{body['default_branch']}"

    def dispatch(self, repo, workflow, ref, inputs, run_name):
        ref = ref or self._default_ref(repo)          # repositories do not all use `main` (the packaging repos from Salsa use `master`)
        st, body = self._request("POST", f"{self.API}/repos/{repo}/actions/workflows/{workflow}/dispatches", {"ref": ref, "inputs": inputs})
        if st != 204:
            raise TransportError(f"dispatch failed: HTTP {st} {body}")
        return None

    def _paged(self, url: str, key: str):
        for page in range(1, self.page_limit + 1):
            st, body = self._request("GET", f"{url}{'&' if '?' in url else '?'}per_page=100&page={page}")
            if st != 200:
                raise TransportError(f"GET {url}: HTTP {st}")
            items = body.get(key, [])
            yield from items
            if len(items) < 100:
                return
        raise TransportError(f"pagination limit ({self.page_limit} pages) reached for {url}")

    def find_runs(self, repo, workflow, run_name):
        return [Run(str(r["id"]), r.get("name") or r.get("display_title", ""), r["status"], r.get("conclusion") or "", r["created_at"], r.get("head_sha", ""))
                for r in self._paged(f"{self.API}/repos/{repo}/actions/workflows/{workflow}/runs?event=workflow_dispatch", "workflow_runs")
                if (r.get("name") == run_name or r.get("display_title") == run_name)]

    def list_artifacts(self, repo, run_id):
        return [Artifact(str(a["id"]), a["name"], bool(a.get("expired"))) for a in self._paged(f"{self.API}/repos/{repo}/actions/runs/{run_id}/artifacts", "artifacts")]

    def download_artifact(self, repo, artifact, dest):
        import io
        import zipfile
        st, data = self._request("GET", f"{self.API}/repos/{repo}/actions/artifacts/{artifact.artifact_id}/zip", None, True)
        if st != 200 or not isinstance(data, bytes):
            raise TransportError(f"artifact download failed: HTTP {st}")
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for m in z.infolist():
                target = (dest / m.filename).resolve()
                if not str(target).startswith(str(dest.resolve())):
                    raise TransportError(f"artifact member escapes the destination: {m.filename}")
            z.extractall(dest)
        return dest
