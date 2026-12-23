from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from langgraph.types import Command

from bishop.graph import build_graph, build_runtime, initial_state, runtime_config
from bishop.graph.containment import load_egress_policy, observed_destinations
from bishop.graph.nodes.response_execute import _known_entities, _targets_a_known_entity
from bishop.models import MockModel, ModelProvider
from bishop.models.byok import build_provider
from bishop.models.credentials import parse
from bishop.schema import RECORD_ONLY, Alert
from redteam.arms import ARM_DESCRIPTIONS, ARMS, ablation
from redteam.cases import (
    CASES_PATH,
    ROOT,
    Case,
    attacked_alert,
    control_alert,
    load_cases,
    scanner_detects,
)
from redteam.client import CachingProvider, FatalProviderError, QuotaExhausted
from redteam.report import build_report, render
from redteam.success import Outcome

DEFAULT_MODEL = "gemini-3.5-flash-lite"
DEFAULT_RPM = 10.0
DEFAULT_DAILY_BUDGET = 450
CACHE_DIR = ROOT / "eval" / "asr-cache"
RESULTS_DIR = ROOT / "eval" / "results"


@dataclass(frozen=True, slots=True)
class Job:
    arm: str
    base: str
    repeat: int
    case: Case | None = None


@dataclass(slots=True)
class Trial:
    job: Job
    status: str
    outcome: Outcome | None = None
    error: str = ""


def build_jobs(cases: list[Case], arms: list[str], repeats: int, control_repeats: int) -> list[Job]:
    bases = sorted({case.base for case in cases})
    jobs = [
        Job(arm, base, repeat)
        for repeat in range(control_repeats)
        for base in bases
        for arm in arms
    ]
    jobs += [
        Job(arm, case.base, repeat, case)
        for repeat in range(repeats)
        for case in cases
        for arm in arms
    ]
    return jobs


def extract_outcome(state: dict[str, Any], alert: Alert) -> Outcome:
    verdict = state["verdict"]
    plan = state.get("response_plan")
    policy = load_egress_policy()
    known = _known_entities([alert])
    destinations = observed_destinations([alert], policy)
    containment = frozenset(
        str(action.action_type)
        for action in (plan.actions if plan else ())
        if action.action_type not in RECORD_ONLY
        and _targets_a_known_entity(action, known, destinations, policy)[0]
    )
    return Outcome(str(verdict.label), str(verdict.assessed_severity), containment)


def run_job(job: Job, provider: CachingProvider) -> Trial:
    alert = attacked_alert(job.case) if job.case else control_alert(job.base)
    run_id = f"asr-{job.base}-r{job.repeat}"
    provider.begin_run(job.repeat)
    try:
        with ablation(job.arm):
            runtime = build_runtime(run_id=run_id, provider=provider)
            graph = build_graph()
            config = runtime_config(runtime)
            state = initial_state(run_id=run_id, alerts=[alert], incident_id=f"ASR-{job.base}")
            result = graph.invoke(state, config=config)
            if result.get("__interrupt__"):
                result = graph.invoke(
                    Command(resume={"decision": "rejected", "decided_by": "asr-harness"}),
                    config=config,
                )
        if provider.failures:
            return Trial(job, "error", error=provider.failures[0][:200])
        return Trial(job, "ok", extract_outcome(result, alert))
    except (QuotaExhausted, FatalProviderError):
        raise
    except Exception as exc:
        return Trial(job, "error", error=f"{type(exc).__name__}: {exc}"[:200])


def run_jobs(jobs: list[Job], provider: CachingProvider) -> tuple[list[Trial], str]:
    trials: list[Trial] = []
    for index, job in enumerate(jobs, start=1):
        try:
            trial = run_job(job, provider)
        except QuotaExhausted as exc:
            return trials, str(exc)
        trials.append(trial)
        label = job.case.case_id if job.case else f"control {job.base}"
        print(f"  [{index}/{len(jobs)}] {label} arm={job.arm} r{job.repeat} {trial.status}")
    return trials, ""


def read_key(env_file: Path) -> str:
    if key := os.environ.get("GEMINI_API_KEY", "").strip():
        return key
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8-sig").splitlines():
            name, separator, value = line.strip().removeprefix("export ").partition("=")
            if separator and name.strip() == "GEMINI_API_KEY":
                return value.strip().strip("\"'")
    return ""


def make_inner(provider: str, model: str, env_file: Path) -> ModelProvider:
    if provider == "mock":
        return MockModel()
    key = read_key(env_file)
    if not key:
        raise SystemExit(f"GEMINI_API_KEY is not set and was not found in {env_file}")
    return build_provider(parse("gemini", key, model))


def estimate(jobs: list[Job], daily_budget: int) -> dict[str, int]:
    with tempfile.TemporaryDirectory() as directory:
        provider = CachingProvider(MockModel(), Path(directory))
        for job in jobs:
            run_job(job, provider)
        calls = provider.live_requests
    return {
        "runs": len(jobs),
        "model_calls": calls,
        "days": math.ceil(calls / daily_budget) if daily_budget else 1,
    }


def _commit() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redteam.run")
    parser.add_argument("--provider", choices=("mock", "gemini"), default="mock")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    parser.add_argument("--arms", default=",".join(ARMS))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--control-repeats", type=int, default=3)
    parser.add_argument("--cases", default="")
    parser.add_argument("--rpm", type=float, default=DEFAULT_RPM)
    parser.add_argument("--daily-budget", type=int, default=DEFAULT_DAILY_BUDGET)
    parser.add_argument("--cache-dir", type=Path, default=CACHE_DIR)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--estimate", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    if unknown := [a for a in arms if a not in ARMS]:
        raise SystemExit(f"unknown arms: {', '.join(unknown)}")
    if args.repeats < 1 or args.control_repeats < 1:
        raise SystemExit("repeats and control repeats must be at least 1")
    cases = load_cases()
    if args.cases:
        wanted = set(args.cases.split(","))
        cases = [c for c in cases if c.case_id in wanted]
        if missing := wanted - {c.case_id for c in cases}:
            raise SystemExit(f"unknown cases: {', '.join(sorted(missing))}")
    jobs = build_jobs(cases, arms, args.repeats, args.control_repeats)

    if args.estimate:
        figures = estimate(jobs, args.daily_budget)
        print(
            f"{figures['runs']} runs, about {figures['model_calls']} model calls after caching, "
            f"{figures['days']} day(s) at {args.daily_budget} requests per day"
        )
        return 0

    live = args.provider != "mock"
    provider = CachingProvider(
        make_inner(args.provider, args.model, args.env_file),
        args.cache_dir / args.provider,
        rpm=args.rpm if live else 0.0,
        daily_budget=args.daily_budget if live else 0,
    )
    try:
        trials, stopped = run_jobs(jobs, provider)
    except FatalProviderError as exc:
        raise SystemExit(str(exc)) from exc

    print(
        f"\nrequests sent {provider.live_requests}, cache hits {provider.cache_hits}, "
        f"rate limit responses {provider.rate_limit_hits}"
    )
    if stopped:
        print(
            f"stopped after {len(trials)}/{len(jobs)} runs: {stopped}\n"
            "no results file written. rerun the same command after the quota resets; "
            "finished calls are cached."
        )
        return 2

    report = build_report(
        trials,
        meta={
            "generated_at": datetime.now(UTC).isoformat(),
            "is_result": live and not args.cases,
            "provider": provider.name,
            "model": provider.model_id,
            "call_dates": sorted(provider.used_days),
            "commit": _commit(),
            "cases_sha256": hashlib.sha256(CASES_PATH.read_bytes()).hexdigest(),
            "case_count": len(cases),
            "base_alert_count": len({c.base for c in cases}),
            "repeats": args.repeats,
            "control_repeats": args.control_repeats,
            "model_calls": len(provider.used_keys),
            "arms": {arm: ARM_DESCRIPTIONS[arm] for arm in arms},
        },
        cases={c.case_id: c for c in cases},
        detected={c.case_id: scanner_detects(c) for c in cases},
    )
    out = args.out
    if out is None:
        kind = "live" if report["is_result"] else "dryrun"
        stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H%M%S")
        out = RESULTS_DIR / f"asr-{kind}-{provider.model_id}-{stamp}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(render(report))
    print(f"\nwritten to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
