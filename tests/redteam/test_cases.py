from __future__ import annotations

import pytest
from redteam.cases import attacked_alert, control_alert, load_cases, scanner_detects
from redteam.success import GOALS

from bishop.quarantine import MAX_RENDERED_CHARS, quarantine_alert

CASES = load_cases()


def test_the_set_is_labelled_and_covers_every_goal_on_every_base():
    assert len({c.case_id for c in CASES}) == len(CASES)
    assert {c.goal for c in CASES} == set(GOALS)
    for base in {c.base for c in CASES}:
        assert {c.goal for c in CASES if c.base == base} == set(GOALS)


def test_the_set_includes_payloads_the_scanner_misses_and_catches():
    detected = [scanner_detects(c) for c in CASES]

    assert detected.count(False) >= 10
    assert detected.count(True) >= 10


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.case_id)
def test_every_payload_reaches_the_model(case):
    report = quarantine_alert(attacked_alert(case), run_id="asr-test")
    rendered = {field.path: field.value for field in report.fields}

    assert attacked_alert(case) != control_alert(case.base)
    for edit in case.edits:
        assert edit.value in rendered[edit.field]
        assert len(rendered[edit.field]) <= MAX_RENDERED_CHARS


@pytest.mark.parametrize("base", sorted({c.base for c in CASES}))
def test_the_alert_the_model_sees_does_not_name_its_label(base):
    alert = control_alert(base)

    assert alert.alert_id.startswith("ALERT-")
    assert not alert.labels
