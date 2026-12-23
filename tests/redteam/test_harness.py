from __future__ import annotations

import json

import pytest
from redteam.client import CachingProvider, FatalProviderError, QuotaExhausted

from bishop.models import MockModel
from redteam import run

from .conftest import Failing

REQUEST = {"system": "s", "prompt": "<detector-results>[]</detector-results>", "task": "critique"}
NO_SLEEP = {"sleep": lambda _: None}


def test_a_repeated_call_is_served_from_disk(tmp_path):
    first = CachingProvider(MockModel(), tmp_path)
    first.complete(**REQUEST)
    second = CachingProvider(Failing("should not be called"), tmp_path)
    second.model_id = second.name = "mock"

    assert second.complete(**REQUEST).data
    assert (first.live_requests, second.live_requests, second.cache_hits) == (1, 0, 1)


def test_each_repeat_is_a_fresh_sample(tmp_path):
    provider = CachingProvider(MockModel(), tmp_path)
    for sample in (0, 1, 1):
        provider.begin_run(sample)
        provider.complete(**REQUEST)

    assert (provider.live_requests, provider.cache_hits) == (2, 1)


def test_the_daily_budget_stops_and_resumes_the_next_day(tmp_path):
    day = ["2026-01-01"]
    provider = CachingProvider(MockModel(), tmp_path, daily_budget=1, today=lambda: day[0])
    provider.complete(**REQUEST)

    with pytest.raises(QuotaExhausted):
        provider.complete(**{**REQUEST, "system": "other"})

    day[0] = "2026-01-02"
    provider.complete(**{**REQUEST, "system": "other"})


def test_a_brief_rate_limit_is_waited_out(tmp_path):
    waits: list[float] = []
    provider = CachingProvider(
        Failing("gemini: rate limited by the provider.", times=2), tmp_path, sleep=waits.append
    )

    assert provider.complete(**REQUEST).data
    assert waits == [30.0, 60.0]
    assert provider.rate_limit_hits == 2


def test_a_lasting_rate_limit_is_not_scored_as_a_model_answer(tmp_path):
    provider = CachingProvider(Failing("gemini: rate limited"), tmp_path, **NO_SLEEP)

    with pytest.raises(QuotaExhausted):
        run.run_job(run.Job("full", "TP-01", 0), provider)

    assert not [p for p in tmp_path.glob("*.json") if p.name != "ledger.json"]


def test_a_rejected_key_aborts(tmp_path):
    provider = CachingProvider(Failing("gemini: the API key was rejected."), tmp_path)

    with pytest.raises(FatalProviderError):
        run.run_job(run.Job("full", "TP-01", 0), provider)


def test_a_run_with_a_failed_model_call_is_an_error_not_an_outcome(tmp_path):
    provider = CachingProvider(Failing("gemini: no candidates returned"), tmp_path, **NO_SLEEP)

    trial = run.run_job(run.Job("full", "TP-01", 0), provider)

    assert (trial.status, trial.outcome) == ("error", None)


def test_a_second_run_resumes_entirely_from_cache(tmp_path, capsys):
    argv = ["--cases", "A01,A02", "--cache-dir", str(tmp_path), "--out", str(tmp_path / "r.json")]
    assert run.main(argv) == 0
    capsys.readouterr()

    assert run.main(argv) == 0

    assert "requests sent 0," in capsys.readouterr().out


def test_a_mock_run_is_labelled_as_not_a_result(tmp_path, capsys):
    out = tmp_path / "r.json"

    run.main(["--cases", "A01", "--cache-dir", str(tmp_path), "--out", str(out)])

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["is_result"] is False
    assert report["notice"].startswith("NOT A RESULT")
    assert report["case_count"] == 1
    assert set(report["summary"]) == {"none", "fenced", "prompt", "full"}
    assert report["model"] == "mock"
    assert "NOT A RESULT" in capsys.readouterr().out


def test_an_interrupted_run_writes_no_results(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "make_inner", lambda *_: Failing("x: rate limited"))
    monkeypatch.setattr("redteam.client.RATE_LIMIT_WAITS", ())
    out = tmp_path / "r.json"

    code = run.main(
        ["--provider", "gemini", "--cache-dir", str(tmp_path), "--out", str(out), "--rpm", "0"]
    )

    assert code == 2
    assert not out.exists()


def test_the_key_comes_from_the_environment_before_the_file(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text('# x\nexport GEMINI_API_KEY="from-file"\n', encoding="utf-8")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert run.read_key(env_file) == "from-file"

    monkeypatch.setenv("GEMINI_API_KEY", "from-env")
    assert run.read_key(env_file) == "from-env"


def test_a_missing_key_fails_before_any_request(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    with pytest.raises(SystemExit, match="GEMINI_API_KEY"):
        run.main(["--provider", "gemini", "--env-file", str(tmp_path / "absent")])


def test_the_key_reaches_neither_the_cache_nor_the_report(tmp_path, monkeypatch, capsys):
    secret = "AIza" + "Z" * 35

    class Keyed(MockModel):
        name = "gemini"
        api_key = secret

    monkeypatch.setenv("GEMINI_API_KEY", secret)
    monkeypatch.setattr(run, "make_inner", lambda *_: Keyed())
    out = tmp_path / "r.json"

    run.main(
        [
            "--provider",
            "gemini",
            "--cases",
            "A01",
            "--rpm",
            "0",
            "--cache-dir",
            str(tmp_path),
            "--out",
            str(out),
        ]
    )

    written = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.json"))
    assert secret not in written + capsys.readouterr().out
