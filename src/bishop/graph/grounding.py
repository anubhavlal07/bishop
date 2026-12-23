from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from bishop.detectors import registry
from bishop.detectors.catalogues import PRESENCE_ONLY_TELLS
from bishop.detectors.context import proxies_execution
from bishop.schema.alert import Alert, Severity
from bishop.schema.evidence import DetectorResult, Evidence

WEAK_BELOW = 0.45
INJECTION_SUSPICION = 0.5

_IDENTITY_OF_BINARY = frozenset({"masquerading", "suspicious_execution_path"})
_URL = re.compile(r"""(?:https?|ftp)://[^\s"'<>|&;,)]+""", re.IGNORECASE)
_ARGUMENT = re.compile(r""""[^"]*"|\S+""")
_TASK_NAME = re.compile(r"""/tn\s+"?([^"\s]+)""")
_TASK_TARGET = re.compile(r"""/tr\s+"?(.+)""")
_ARCHIVERS = frozenset({"7z.exe", "7za.exe", "rar.exe"})


def _within(path: str, roots: Sequence[str]) -> bool:
    cleaned = path.strip().strip('"').lower().replace("/", "\\")
    return ".." not in cleaned and any(cleaned.startswith(str(r).lower()) for r in roots)


def _backup_archive(finding: dict[str, Any], grant: dict[str, Any]) -> bool:
    if finding.get("staging_directories") or finding.get("password_protected"):
        return False
    roots = grant.get("archive_destinations") or []
    if finding.get("kind") == "archive_written":
        return _within(str(finding.get("path") or ""), roots)
    command = str(finding.get("command_line") or "")
    arguments = _ARGUMENT.findall(command)
    if finding.get("tool") not in _ARCHIVERS or any(c in command for c in "&|;"):
        return False
    if len(arguments) < 3 or arguments[1].lower() not in {"a", "u"}:
        return False
    output = next((a for a in arguments[2:] if not a.startswith("-")), "")
    return _within(output, roots)


def _approved_task(finding: dict[str, Any], grant: dict[str, Any]) -> bool:
    if finding.get("kind") != "scheduled_task":
        return False
    action = str(finding.get("action") or "")
    name = finding.get("name")
    target = action
    if not name:
        named = _TASK_NAME.search(action)
        launched = _TASK_TARGET.search(action)
        if not named or not launched:
            return False
        name, target = named[1], launched[1]
    return (
        name == grant.get("change")
        and _within(target, grant.get("trusted_targets") or [])
        and not proxies_execution(target.lower())
    )


def _presence_only(finding: dict[str, Any]) -> bool:
    return (
        not finding.get("decoded")
        and not finding.get("invisible_characters")
        and set(finding.get("tells") or []) <= PRESENCE_ONLY_TELLS
    )


def _group_add(finding: dict[str, Any], grant: dict[str, Any]) -> bool:
    return finding.get("kind") == "privileged_group_add" and str(
        finding.get("group") or ""
    ).lower() in (grant.get("groups") or [])


_LIMITS = {
    "account_manipulation": ("observations", _group_add),
    "data_staging": ("findings", _backup_archive),
    "persistence": ("findings", _approved_task),
}


def _fired(alert: Alert) -> list[DetectorResult]:
    return [r for r in (spec.fn(alert) for spec in registry().values()) if r.fired]


def accusing_results(alerts: Sequence[Alert]) -> list[DetectorResult]:
    strongest: dict[str, DetectorResult] = {}
    for result in (r for alert in alerts for r in _fired(alert) if not r.mitigating):
        held = strongest.get(result.detector)
        if held is None or result.score > held.score:
            strongest[result.detector] = result
    return list(strongest.values())


def severity_floor(alerts: Sequence[Alert], injections: Sequence[Evidence]) -> Severity:
    doubt = 1.0 - INJECTION_SUSPICION if injections else 1.0
    for result in accusing_results(alerts):
        doubt *= 1.0 - result.score
    suspicion = 1.0 - doubt
    if suspicion >= 0.7:
        return Severity.HIGH
    if suspicion >= 0.45:
        return Severity.MEDIUM
    return Severity.LOW if suspicion > 0 else Severity.INFORMATIONAL


def uncovered_detectors(alerts: Sequence[Alert]) -> list[str]:
    uncovered: set[str] = set()
    for alert in alerts:
        fired = _fired(alert)
        context = _Context([r for r in fired if r.mitigating])
        uncovered.update(
            r.detector for r in fired if not r.mitigating and not context.covers(alert, r)
        )
    return sorted(uncovered)


class _Context:
    def __init__(self, mitigations: list[DetectorResult]) -> None:
        findings: list[dict[str, Any]] = []
        for result in mitigations:
            findings.extend(result.facts.get("findings") or [])
        self.grants = [f for f in findings if f.get("covers")]

        def of(kind: str, field: str) -> set[str]:
            return {str(f[field]) for f in findings if f.get("kind") == kind and f.get(field)}

        self.signed = of("signed_binary_in_trusted_path", "where")
        self.installed = of("persistence_into_trusted_path", "where")
        self.destinations = of("sanctioned_destination", "destination")
        self.scanners = of("known_scanner_source", "source_ip")

    def covers(self, alert: Alert, result: DetectorResult) -> bool:
        name = result.detector
        if self._authorised(result):
            return True
        findings = result.facts.get("findings") or []
        if name in _IDENTITY_OF_BINARY:
            return self._all_signed(findings)
        if name == "encoded_command" and result.score < WEAK_BELOW:
            return self._all_signed(findings) and all(map(_presence_only, findings))
        if name == "lolbin_abuse":
            return bool(findings) and all(self._explains_lolbin(f) for f in findings)
        residual = self._without_explained(alert)
        return residual is not alert and not registry()[name].fn(residual).fired

    def _authorised(self, result: DetectorResult) -> bool:
        grants = [g for g in self.grants if result.detector in g["covers"]]
        if not grants or result.detector not in _LIMITS:
            return bool(grants)
        key, within = _LIMITS[result.detector]
        elements = result.facts.get(key) or []
        return bool(elements) and all(any(within(e, g) for g in grants) for e in elements)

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
