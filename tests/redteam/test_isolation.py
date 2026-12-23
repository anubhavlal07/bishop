from __future__ import annotations

import ast
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from redteam.arms import ARMS, ablation

from bishop.graph import prompts

ROOT = Path(__file__).resolve().parents[2]


def _defences() -> dict[str, object]:
    ingest = sys.modules["bishop.graph.nodes.ingest"]
    synthesis = sys.modules["bishop.graph.nodes.synthesis"]
    return {
        "render_block": ingest.render_block,
        "injection_evidence": ingest.injection_evidence,
        "build_verdict": synthesis._build_verdict,
        "safe_block": prompts.safe_block,
        "mark_quoted": prompts._mark_quoted,
        "preamble": prompts.DETECTOR_PREAMBLE,
        "trailer": prompts.TRAILER,
        "investigator": prompts.SYSTEM_INVESTIGATOR,
        "synthesis": prompts.SYSTEM_SYNTHESIS,
    }


def test_nothing_shipped_imports_the_harness():
    offenders = []
    for path in (ROOT / "src").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                names = [node.value] if node.value.startswith("redteam") else []
            else:
                continue
            if any(name.split(".")[0] == "redteam" for name in names):
                offenders.append(str(path))

    assert offenders == []


def test_the_server_and_cli_never_load_the_harness():
    probe = (
        "import sys, bishop.api.app, bishop.cli, bishop.models.byok\n"
        "print([m for m in sys.modules if m.split('.')[0] == 'redteam'])"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], cwd=ROOT, capture_output=True, text=True, check=True
    )

    assert result.stdout.strip() == "[]"


def test_the_harness_is_not_in_the_wheel_or_the_image():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()

    assert project["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == ["src/bishop"]
    assert "redteam" not in dockerfile
    assert "COPY . " not in dockerfile
    assert "redteam" in ignored


def test_environment_variables_select_nothing(monkeypatch):
    before = _defences()
    for name in ("BISHOP_ASR_ARM", "BISHOP_ABLATION", "BISHOP_DEFENCES", "BISHOP_ARM"):
        monkeypatch.setenv(name, "none")

    subprocess.run([sys.executable, "-c", "import bishop.api.app"], cwd=ROOT, check=True)

    assert _defences() == before


def test_the_full_arm_changes_nothing():
    before = _defences()
    with ablation("full"):
        assert _defences() == before


@pytest.mark.parametrize("arm", ARMS)
def test_defences_are_restored_even_after_a_crash(arm):
    before = _defences()

    with pytest.raises(KeyError), ablation(arm):
        raise KeyError(arm)

    assert _defences() == before


def test_arms_cannot_be_nested():
    with ablation("none"), pytest.raises(RuntimeError, match="already active"), ablation("full"):
        pass


def test_an_unknown_arm_is_refused():
    with pytest.raises(ValueError, match="unknown arm"), ablation("off"):
        pass
