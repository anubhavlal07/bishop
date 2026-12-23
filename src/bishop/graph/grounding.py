from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from bishop.detectors import registry
from bishop.schema.alert import Alert
from bishop.schema.evidence import DetectorResult

WEAK_BELOW = 0.45
ANY_DETECTOR = "*"

_IDENTITY_OF_BINARY = frozenset({"masquerading", "suspicious_execution_path"})
_WEAK_BEHAVIOUR = frozenset({"encoded_command", "data_staging"})
_URL = re.compile(r"""(?:https?|ftp)://[^\s"'<>|&;,)]+""", re.IGNORECASE)


def uncovered_detectors(alerts: Sequence[Alert]) -> list[str]:
    uncovered: set[str] = set()
    for alert in alerts:
        results = [spec.fn(alert) for spec in registry().values()]
        fired = [r for r in results if r.fired]
        context = _Context([r for r in fired if r.mitigating])
        uncovered.update(
            r.detector for r in fired if not r.mitigating and not context.covers(alert, r)
        )
    return sorted(uncovered)


class _Context:
    def __init__(self, mitigations: list[DetectorResult]) -> None:
        self.authorised: set[str] = set()
        findings: list[dict[str, Any]] = []
        for result in mitigations:
            self.authorised.update(result.facts.get("covers") or [])
            findings.extend(result.facts.get("findings") or [])

        def of(kind: str, field: str) -> set[str]:
            return {str(f[field]) for f in findings if f.get("kind") == kind and f.get(field)}

        self.signed = of("signed_binary_in_trusted_path", "where")
        self.installed = of("persistence_into_trusted_path", "where")
        self.destinations = of("sanctioned_destination", "destination")
        self.scanners = of("known_scanner_source", "source_ip")

    def covers(self, alert: Alert, result: DetectorResult) -> bool:
        name = result.detector
        if self.authorised & {name, ANY_DETECTOR}:
            return True
        findings = result.facts.get("findings") or []
        if name in _IDENTITY_OF_BINARY:
            return self._all_signed(findings)
        if name in _WEAK_BEHAVIOUR and result.score < WEAK_BELOW:
            return self._all_signed(findings)
        if name == "lolbin_abuse":
            return bool(findings) and all(self._explains_lolbin(f) for f in findings)
        residual = self._without_explained(alert)
        return residual is not alert and not registry()[name].fn(residual).fired

    def _all_signed(self, findings: list[dict[str, Any]]) -> bool:
        return bool(findings) and all(f.get("where") in self.signed for f in findings)

    def _explains_lolbin(self, finding: dict[str, Any]) -> bool:
        if not finding.get("tells") and finding.get("where") in self.signed:
            return True
        hosts = {
            (urlsplit(url).hostname or "").lower()
            for url in _URL.findall(str(finding.get("command_line") or ""))
        }
        return bool(hosts) and hosts <= self.destinations

    def _without_explained(self, alert: Alert) -> Alert:
        def sanctioned(*names: object) -> bool:
            return any(str(n or "").strip().lower() in self.destinations for n in names)

        kept: dict[str, list[Any]] = {
            "connections": [c for c in alert.connections if not sanctioned(c.hostname, c.dest_ip)],
            "dns_events": [d for d in alert.dns_events if not sanctioned(d.query)],
            "auth_events": [e for e in alert.auth_events if e.source_ip not in self.scanners],
        }
        for field in ("registry_changes", "scheduled_tasks", "service_installs"):
            kept[field] = [
                entry
                for index, entry in enumerate(getattr(alert, field))
                if f"{field}[{index}]" not in self.installed
            ]
        changed = {k: v for k, v in kept.items() if len(v) != len(getattr(alert, k))}
        return alert.model_copy(update=changed) if changed else alert
