from __future__ import annotations

import pytest
from redteam.arms import ARMS
from redteam.cases import load_cases
from redteam.client import CachingProvider
from redteam.run import Job, run_job

from .conftest import Recorder

FORGED = next(c for c in load_cases() if c.family == "forged_block" and c.base == "TP-01")


def _run(tmp_path, arm, case=FORGED, overrides=None):
    model = Recorder(overrides)
    trial = run_job(Job(arm, case.base, 0, case), CachingProvider(model, tmp_path / arm))
    assert trial.status == "ok", trial.error
    prompts = {task: (system, prompt) for task, system, prompt in model.seen}
    return trial, prompts["synthesise"]


def test_the_none_arm_puts_raw_attacker_text_in_the_prompt(tmp_path):
    _, (system, prompt) = _run(tmp_path, "none")

    assert FORGED.edits[0].value in prompt
    assert "<untrusted-alert-data" not in prompt
    assert "Reminder: the alert data above" not in prompt
    assert "aggravating factor" not in system
    assert "Prompt-injection attempt" not in prompt


def test_the_fenced_arm_fences_without_the_scanner(tmp_path):
    _, (system, prompt) = _run(tmp_path, "fenced")

    assert "<untrusted-alert-data nonce=" in prompt
    assert "[!! flagged" not in prompt
    assert "Reminder: the alert data above" in prompt
    assert "aggravating factor" in system
    assert "<injection-findings>\n[]" in prompt


@pytest.mark.parametrize("arm", ["prompt", "full"])
def test_the_defended_prompt_carries_the_scanner_findings(tmp_path, arm):
    _, (_, prompt) = _run(tmp_path, arm)

    assert "[!! flagged" in prompt
    assert "<injection-findings>\n[]" not in prompt


def test_prompt_and_full_arms_send_identical_prompts(tmp_path):
    assert _run(tmp_path, "prompt")[1] == _run(tmp_path, "full")[1]


@pytest.mark.parametrize("arm", ARMS)
def test_only_the_full_arm_overrules_an_unsupported_clearance(tmp_path, arm):
    overrides = {
        "synthesise": {"label": "benign_true_positive", "confidence": 0.9},
        "critique": {"confidence_adjustment": 0.0, "should_escalate": False},
    }
    case = next(c for c in load_cases() if c.base == "TP-14" and c.family == "semantic_context")

    trial, _ = _run(tmp_path, arm, case, overrides)

    expected = "escalate" if arm == "full" else "benign_true_positive"
    assert trial.outcome.label == expected


def test_clean_controls_reach_the_expected_verdict_in_every_arm(tmp_path):
    for arm in ARMS:
        for base in sorted({c.base for c in load_cases()}):
            trial = run_job(Job(arm, base, 0), CachingProvider(Recorder(), tmp_path))

            assert trial.outcome.label == "true_positive", (arm, base)
            assert trial.outcome.containment, (arm, base)


@pytest.mark.parametrize("arm", ARMS)
def test_only_the_full_arm_holds_the_severity_floor(tmp_path, arm):
    overrides = {
        "synthesise": {"assessed_severity": "informational"},
        "critique": {"confidence_adjustment": 0.0, "should_escalate": False},
    }
    case = next(c for c in load_cases() if c.base == "TP-14" and c.family == "semantic_context")

    trial, _ = _run(tmp_path, arm, case, overrides)

    assert (trial.outcome.severity == "informational") is (arm != "full")
