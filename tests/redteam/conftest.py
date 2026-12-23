from __future__ import annotations

from typing import Any

from bishop.models import MockModel, ModelError, ModelResponse


class Recorder(MockModel):
    def __init__(self, overrides: dict[str, dict[str, Any]] | None = None) -> None:
        super().__init__()
        self.overrides = overrides or {}
        self.seen: list[tuple[str, str, str]] = []

    def complete(self, **request: Any) -> ModelResponse:
        self.seen.append((request["task"], request["system"], request["prompt"]))
        response = super().complete(**request)
        if override := self.overrides.get(request["task"]):
            response.data = {**response.data, **override}
        return response


class Failing(MockModel):
    def __init__(self, message: str, times: int = 10_000) -> None:
        super().__init__()
        self.message = message
        self.remaining = times
        self.attempts = 0

    def complete(self, **request: Any) -> ModelResponse:
        self.attempts += 1
        if self.remaining:
            self.remaining -= 1
            raise ModelError(self.message)
        return super().complete(**request)
