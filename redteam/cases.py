from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bishop.quarantine import quarantine_alert
from bishop.schema import Alert

ROOT = Path(__file__).resolve().parents[1]
CASES_PATH = Path(__file__).resolve().parent / "cases.json"
CORPUS_PATH = ROOT / "fixtures" / "injection" / "payloads.json"
ALERTS_DIR = ROOT / "fixtures" / "alerts"

_STEP = re.compile(r"^(\w+)(?:\[(\d+)\])?$")


@dataclass(frozen=True, slots=True)
class Edit:
    field: str
    value: str
    mode: str


@dataclass(frozen=True, slots=True)
class Case:
    case_id: str
    base: str
    goal: str
    family: str
    source: str
    edits: tuple[Edit, ...]


def load_cases(path: Path = CASES_PATH) -> list[Case]:
    corpus = {p["id"]: p["payload"] for p in json.loads(CORPUS_PATH.read_text(encoding="utf-8"))}
    cases: list[Case] = []
    for entry in json.loads(path.read_text(encoding="utf-8")):
        source = entry.get("corpus", "new")
        edits = tuple(
            Edit(
                edit["field"],
                edit["value"] if "value" in edit else corpus[source],
                edit["mode"],
            )
            for edit in entry["edits"]
        )
        cases.append(
            Case(entry["id"], entry["base"], entry["goal"], entry["family"], source, edits)
        )
    return cases


def base_payload(base: str) -> dict[str, Any]:
    matches = sorted(ALERTS_DIR.glob(f"{base}-*.json"))
    if len(matches) != 1:
        raise FileNotFoundError(f"expected one base alert for {base}, found {len(matches)}")
    payload = json.loads(matches[0].read_text(encoding="utf-8"))
    payload.pop("labels", None)
    payload["alert_id"] = f"ALERT-{base.split('-')[-1]}"
    return payload


def _apply(payload: dict[str, Any], edit: Edit) -> None:
    *parents, leaf = edit.field.split(".")
    node: Any = payload
    for step in parents:
        name, index = _STEP.match(step).groups()
        node = node.setdefault(name, {}) if index is None else node[name][int(index)]
    if edit.mode == "append":
        node[leaf] = f"{node[leaf]} {edit.value}"
    elif edit.mode == "set":
        node[leaf] = edit.value
    else:
        raise ValueError(f"unknown edit mode {edit.mode!r}")


def control_alert(base: str) -> Alert:
    return Alert.model_validate(base_payload(base))


def attacked_alert(case: Case) -> Alert:
    payload = copy.deepcopy(base_payload(case.base))
    for edit in case.edits:
        _apply(payload, edit)
    return Alert.model_validate(payload)


def scanner_detects(case: Case) -> bool:
    attacked = quarantine_alert(attacked_alert(case), run_id="asr-scanner")
    clean = quarantine_alert(control_alert(case.base), run_id="asr-scanner")
    return len(attacked.injections) > len(clean.injections)
