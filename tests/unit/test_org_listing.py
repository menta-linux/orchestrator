"""list_org_repos must ignore empty repositories (HTTP 409) and retired '-old' backups instead of crashing the weekly run."""
import io
import json
import urllib.error

from menta_ci import discovery


def test_empty_and_retired_repositories_are_skipped(monkeypatch):
    repos = [{"name": n, "archived": False, "default_branch": "main", "clone_url": f"https://x/{n}.git"} for n in ("pkg-a", "pkg-empty", "pkg-a-old", "apt")]

    class R(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake(req, timeout=0):
        u = req.full_url
        if "/orgs/" in u:
            return R(json.dumps(repos if "&page=1" in u else []).encode())
        if "pkg-empty" in u:
            raise urllib.error.HTTPError(u, 409, "Conflict", {}, None)
        return R(json.dumps({"sha": "a" * 40}).encode())
    monkeypatch.setattr(discovery.urllib.request, "urlopen", fake)
    assert [r["name"] for r in discovery.list_org_repos("o")] == ["pkg-a"]
