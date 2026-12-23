from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bishop.models import ModelError, ModelProvider, ModelResponse, Usage

PACIFIC = timezone(timedelta(hours=-8))
RATE_LIMIT_WAITS = (30.0, 60.0, 120.0)
TRANSIENT_WAITS = (5.0, 20.0)


class QuotaExhausted(RuntimeError):
    pass


class FatalProviderError(RuntimeError):
    pass


def quota_day() -> str:
    return datetime.now(PACIFIC).date().isoformat()


def _write_json(path: Path, payload: Any) -> None:
    temporary = path.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    temporary.replace(path)


class CachingProvider:
    def __init__(
        self,
        inner: ModelProvider,
        cache_dir: Path,
        *,
        rpm: float = 0.0,
        daily_budget: int = 0,
        sleep: Callable[[float], None] = time.sleep,
        today: Callable[[], str] = quota_day,
    ) -> None:
        self.inner = inner
        self.name = inner.name
        self.model_id = inner.model_id
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.rpm = rpm
        self.daily_budget = daily_budget
        self.sleep = sleep
        self.today = today
        self.sample = 0
        self.failures: list[str] = []
        self.used_keys: set[str] = set()
        self.used_days: set[str] = set()
        self.live_requests = 0
        self.rate_limit_hits = 0
        self.cache_hits = 0
        self._lock = threading.Lock()
        self._next_slot = 0.0

    def begin_run(self, sample: int) -> None:
        self.sample = sample
        self.failures = []

    def _key(self, system: str, prompt: str, schema: dict[str, Any] | None, max_tokens: int) -> str:
        material = [self.name, self.model_id, system, prompt, schema, max_tokens, self.sample]
        return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()

    def _reserve(self) -> None:
        with self._lock:
            ledger_path = self.cache_dir / "ledger.json"
            ledger = (
                json.loads(ledger_path.read_text(encoding="utf-8")) if ledger_path.exists() else {}
            )
            day = self.today()
            spent = ledger.get(day, 0)
            if self.daily_budget and spent >= self.daily_budget:
                raise QuotaExhausted(f"daily budget of {self.daily_budget} requests used on {day}")
            ledger[day] = spent + 1
            _write_json(ledger_path, ledger)
            self.live_requests += 1
            if self.rpm:
                now = time.monotonic()
                wait = max(0.0, self._next_slot - now)
                self._next_slot = max(now, self._next_slot) + 60.0 / self.rpm
                if wait:
                    self.sleep(wait)

    def _call(self, **request: Any) -> ModelResponse:
        limited = transient = 0
        while True:
            self._reserve()
            try:
                return self.inner.complete(**request)
            except ModelError as exc:
                message = str(exc)
                if "API key was rejected" in message:
                    raise FatalProviderError(message) from exc
                if "rate limited" in message:
                    self.rate_limit_hits += 1
                    if limited >= len(RATE_LIMIT_WAITS):
                        raise QuotaExhausted(message) from exc
                    self.sleep(RATE_LIMIT_WAITS[limited])
                    limited += 1
                    continue
                if transient >= len(TRANSIENT_WAITS):
                    self.failures.append(message)
                    raise
                self.sleep(TRANSIENT_WAITS[transient])
                transient += 1

    def complete(
        self,
        *,
        system: str,
        prompt: str,
        task: str,
        schema: dict[str, Any] | None = None,
        max_tokens: int = 4096,
    ) -> ModelResponse:
        key = self._key(system, prompt, schema, max_tokens)
        path = self.cache_dir / f"{key}.json"
        self.used_keys.add(key)
        if path.exists():
            stored = json.loads(path.read_text(encoding="utf-8"))
            self.cache_hits += 1
            self.used_days.add(stored["date"])
            return ModelResponse(
                text=stored["text"],
                data=stored["data"],
                usage=Usage(**stored["usage"]),
                model=stored["model"],
                stop_reason=stored["stop_reason"],
            )
        response = self._call(
            system=system,
            prompt=prompt,
            task=task,
            schema=schema,
            max_tokens=max_tokens,
        )
        date = datetime.now(UTC).date().isoformat()
        self.used_days.add(date)
        _write_json(
            path,
            {
                "task": task,
                "date": date,
                "text": response.text,
                "data": response.data,
                "usage": asdict(response.usage),
                "model": response.model,
                "stop_reason": response.stop_reason,
            },
        )
        return response
