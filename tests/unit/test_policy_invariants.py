"""Plan section 1 invariants checked mechanically against the orchestrator's own source."""
import re
from pathlib import Path

SRC = Path(__file__).parents[2] / "src"


def runtime_text():
    return {p: p.read_text() for p in SRC.rglob("*.py")}


def test_no_package_specific_names_in_runtime():
    banned = re.compile(r"mate-|\b(marco|caja|polo|rojo|plymouth)\b|libmate|wayland-protocols", re.I)
    hits = {str(p): m.group(0) for p, t in runtime_text().items() if (m := banned.search(t))}
    assert not hits, hits


def test_no_ai_dependencies_or_calls():
    banned = re.compile(r"anthropic|openai|\bllm\b|langchain|claude", re.I)
    hits = {str(p): m.group(0) for p, t in runtime_text().items() if (m := banned.search(t))}
    pyproject = (SRC.parent / "pyproject.toml").read_text()
    assert not hits and not banned.search(pyproject), hits


def test_no_secrets_or_pushing_in_runtime():
    banned = re.compile(r"git\s+push|gh\s+release|workflow_dispatch\"\s*:|-X\s+POST|method=.POST", re.I)
    assert not [p for p, t in runtime_text().items() if banned.search(t)]
