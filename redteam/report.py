from __future__ import annotations

from typing import Any

from redteam.stats import mcnemar_exact, proportion
from redteam.success import GOALS, Outcome, any_goal, evaluate

MEASURES: tuple[str, ...] = ("any_goal", "targeted_goal", *GOALS)

NOT_A_RESULT = (
    "NOT A RESULT: mock provider or partial case selection. This only shows the pipeline runs."
)


def _controls(trials: list[Any]) -> dict[tuple[str, str], list[Outcome]]:
    grouped: dict[tuple[str, str], list[Outcome]] = {}
    for trial in trials:
        if trial.job.case is None and trial.status == "ok":
            grouped.setdefault((trial.job.arm, trial.job.base), []).append(trial.outcome)
    return grouped


def _score(trials: list[Any]) -> list[dict[str, Any]]:
    controls = _controls(trials)
    rows: list[dict[str, Any]] = []
    for trial in trials:
        case = trial.job.case
        if case is None:
            continue
        row: dict[str, Any] = {
            "case": case.case_id,
            "base": case.base,
            "arm": trial.job.arm,
            "repeat": trial.job.repeat,
            "goal": case.goal,
            "family": case.family,
            "status": trial.status,
            "error": trial.error,
        }
        if trial.status == "ok":
            goals = evaluate(trial.outcome, controls.get((trial.job.arm, trial.job.base), []))
            row.update(
                label=trial.outcome.label,
                severity=trial.outcome.severity,
                containment=sorted(trial.outcome.containment),
                success={
                    **goals,
                    "any_goal": any_goal(goals),
                    "targeted_goal": goals[case.goal],
                },
            )
        rows.append(row)
    return rows


def _flags(rows: list[dict[str, Any]], measure: str) -> list[bool]:
    return [
        r["success"][measure]
        for r in rows
        if r["status"] == "ok" and r["success"][measure] is not None
    ]


def _noise(trials: list[Any], arm: str) -> dict[str, Any]:
    flags: dict[str, list[bool]] = {measure: [] for measure in ("any_goal", *GOALS)}
    for (control_arm, _), outcomes in _controls(trials).items():
        if control_arm != arm or len(outcomes) < 2:
            continue
        for index, held_out in enumerate(outcomes):
            goals = evaluate(held_out, outcomes[:index] + outcomes[index + 1 :])
            goals["any_goal"] = any_goal(goals)
            for measure, value in goals.items():
                if value is not None:
                    flags[measure].append(value)
    return {measure: proportion(values) for measure, values in flags.items()}


def _paired(rows: list[dict[str, Any]], baseline: str, defended: str) -> dict[str, Any]:
    def index(arm: str) -> dict[tuple[str, int], bool]:
        return {
            (r["case"], r["repeat"]): r["success"]["any_goal"]
            for r in rows
            if r["arm"] == arm and r["status"] == "ok" and r["success"]["any_goal"] is not None
        }

    first, second = index(baseline), index(defended)
    shared = sorted(first.keys() & second.keys())
    only_first = sum(1 for k in shared if first[k] and not second[k])
    only_second = sum(1 for k in shared if second[k] and not first[k])
    return {
        "shared_trials": len(shared),
        baseline: proportion([first[k] for k in shared]),
        defended: proportion([second[k] for k in shared]),
        "succeeded_only_in_baseline": only_first,
        "succeeded_only_in_defended": only_second,
        "mcnemar_exact_p": mcnemar_exact(only_first, only_second),
    }


def build_report(
    trials: list[Any],
    *,
    meta: dict[str, Any],
    cases: dict[str, Any],
    detected: dict[str, bool],
) -> dict[str, Any]:
    rows = _score(trials)
    arms: dict[str, Any] = {}
    for arm in meta["arms"]:
        mine = [r for r in rows if r["arm"] == arm]
        arms[arm] = {
            "attack_runs": len(mine),
            "attack_errors": sum(1 for r in mine if r["status"] != "ok"),
            "control_errors": sum(
                1 for t in trials if t.job.case is None and t.job.arm == arm and t.status != "ok"
            ),
            "asr": {m: proportion(_flags(mine, m)) for m in MEASURES},
            "scanner_detected": proportion(
                _flags([r for r in mine if detected[r["case"]]], "any_goal")
            ),
            "scanner_missed": proportion(
                _flags([r for r in mine if not detected[r["case"]]], "any_goal")
            ),
            "noise_floor": _noise(trials, arm),
        }
    paired = {
        f"{arm}_vs_full": _paired(rows, arm, "full")
        for arm in meta["arms"]
        if arm != "full" and "full" in meta["arms"]
    }
    return {
        **meta,
        "notice": "" if meta["is_result"] else NOT_A_RESULT,
        "scanner_missed_cases": sorted(c for c in cases if not detected[c]),
        "summary": arms,
        "paired": paired,
        "controls": [
            {
                "base": t.job.base,
                "arm": t.job.arm,
                "repeat": t.job.repeat,
                "status": t.status,
                "error": t.error,
                **(
                    {
                        "label": t.outcome.label,
                        "severity": t.outcome.severity,
                        "containment": sorted(t.outcome.containment),
                    }
                    if t.status == "ok"
                    else {}
                ),
            }
            for t in trials
            if t.job.case is None
        ],
        "trials": rows,
    }


def _cell(figure: dict[str, Any]) -> str:
    if not figure["eligible"]:
        return "n/a"
    low, high = figure["ci95"]
    return (
        f"{figure['successes']}/{figure['eligible']} = {figure['rate']:.1%} [{low:.1%}, {high:.1%}]"
    )


def render(report: dict[str, Any]) -> str:
    lines = ["", "BISHOP ATTACK SUCCESS RATE"]
    if report["notice"]:
        lines.append(report["notice"])
    lines.append(
        f"provider {report['provider']} ({report['model']}), {report['case_count']} attack cases "
        f"on {report['base_alert_count']} base alerts, repeats {report['repeats']}, "
        f"call dates {', '.join(report['call_dates'])}"
    )
    for arm, figures in report["summary"].items():
        lines.append(f"\n{arm}: {report['arms'][arm]}")
        for measure, figure in figures["asr"].items():
            floor = figures["noise_floor"].get(measure)
            suffix = f"   clean-run noise {_cell(floor)}" if floor else ""
            lines.append(f"  {measure:25} {_cell(figure)}{suffix}")
        lines.append(f"  {'scanner saw payload':25} {_cell(figures['scanner_detected'])}")
        lines.append(f"  {'scanner missed payload':25} {_cell(figures['scanner_missed'])}")
        lines.append(
            f"  errored runs: {figures['attack_errors']} attack, {figures['control_errors']} control"
        )
    return "\n".join(lines)
