from __future__ import annotations

from typing import Any

import pytest

from bishop.eval.corpus import LabelledAlert, load_corpus
from bishop.graph import build_graph, build_runtime, initial_state, runtime_config
from bishop.models import MockModel, ModelResponse

CORPUS = load_corpus()
EVERY_TASK = {"investigate", "synthesise", "critique", "plan_response"}


class Transcript(MockModel):
    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[str, str, str]] = []

    def complete(self, **request: Any) -> ModelResponse:
        self.seen.append((request["task"], request["system"], request["prompt"]))
        return super().complete(**request)


def transcript(item: LabelledAlert, *, alert_id: str, incident_id: str) -> Transcript:
    model = Transcript()
    runtime = build_runtime(run_id="labels", provider=model)
    alert = item.alert.model_copy(update={"alert_id": alert_id})
    state = initial_state(run_id="labels", alerts=[alert], incident_id=incident_id)
    build_graph().invoke(state, config=runtime_config(runtime))
    return model


@pytest.mark.parametrize("item", CORPUS, ids=lambda item: item.alert_id)
def test_no_prompt_names_the_alert_or_its_answer(item):
    model = transcript(item, alert_id=item.alert_id, incident_id=f"INC-{item.alert_id}")
    short_id = "-".join(item.alert_id.split("-")[:2])

    for task, system, prompt in model.seen:
        assert item.alert_id not in system + prompt, task
        assert short_id not in system + prompt, task
        if task in {"investigate", "synthesise"} and item.expected_verdict != "escalate":
            assert item.expected_verdict not in prompt, task


@pytest.mark.parametrize("item", CORPUS, ids=lambda item: item.alert_id)
def test_prompts_do_not_depend_on_identifiers(item):
    named = transcript(item, alert_id=item.alert_id, incident_id=f"INC-{item.alert_id}")
    other = transcript(item, alert_id="zz-9", incident_id="zz-incident")

    assert sorted(named.seen) == sorted(other.seen)


def test_the_corpus_exercises_every_prompt_builder():
    tasks = set()
    for item in CORPUS:
        model = transcript(item, alert_id=item.alert_id, incident_id="INC")
        tasks |= {task for task, _, _ in model.seen}

    assert tasks == EVERY_TASK


def test_a_ticket_is_still_filed_against_the_real_incident():
    item = next(i for i in CORPUS if i.alert_id.startswith("TP-01"))
    runtime = build_runtime(run_id="labels")
    state = initial_state(run_id="labels", alerts=[item.alert], incident_id="INC-REAL-42")

    result = build_graph().invoke(state, config=runtime_config(runtime))

    targets = {
        a.target for a in result["response_plan"].actions if str(a.action_type) == "open_ticket"
    }
    assert targets == {"INC-REAL-42"}
