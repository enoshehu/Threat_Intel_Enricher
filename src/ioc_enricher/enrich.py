"""Run indicators through the configured sources and collect the results."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .ioc import IOC, IOCType, parse, skip_reason
from .scoring import Severity, risk_score
from .sources import Source, SourceError, Transport


@dataclass
class Result:
    ioc: IOC
    severity: Severity
    score: int | None = None
    note: str | None = None
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    coverage: str | None = None  # e.g. "2/3": sources that answered / sources that apply

    def to_dict(self) -> dict[str, Any]:
        return {
            "indicator": self.ioc.value,
            "input": self.ioc.raw,
            "type": self.ioc.type.value,
            "score": self.score,
            "severity": self.severity.value,
            "coverage": self.coverage,
            "note": self.note,
            "sources": self.sources,
            "errors": self.errors,
        }


def read_indicators(lines: Iterable[str]) -> list[IOC]:
    """Parse input lines, dropping comments and duplicates while keeping order."""
    seen: set[tuple[IOCType, str]] = set()
    iocs: list[IOC] = []
    for line in lines:
        ioc = parse(line)
        if ioc is None:
            continue
        key = (ioc.type, ioc.value)
        if key not in seen:
            seen.add(key)
            iocs.append(ioc)
    return iocs


def enrich(ioc: IOC, sources: list[Source], transport: Transport) -> Result:
    if ioc.type is IOCType.UNKNOWN:
        return Result(ioc, Severity.INVALID, note="not a recognised IP, domain, URL or hash")

    reason = skip_reason(ioc)
    if reason:
        return Result(ioc, Severity.SKIPPED, note=f"{reason}; not sent to external services")

    applicable = [s for s in sources if s.supports(ioc)]
    if not applicable:
        return Result(ioc, Severity.NO_DATA, note="no enabled source supports this indicator type")

    result = Result(ioc, Severity.NO_DATA)
    verdicts = []
    for source in applicable:
        try:
            payload = transport(source.name, ioc, source.request(ioc))
        except SourceError as exc:
            result.errors.append(str(exc))
            continue
        if payload is None:
            result.sources[source.name] = {"found": False}
            continue
        verdict = source.parse(payload)
        verdicts.append(verdict)
        result.sources[source.name] = {"found": True, **verdict.details}

    answered = len(applicable) - len(result.errors)
    result.coverage = f"{answered}/{len(applicable)}"

    if verdicts:
        result.score, result.severity = risk_score(verdicts)
    elif answered == 0:
        result.severity = Severity.ERROR
        result.note = "every applicable source failed"
    else:
        result.note = "no source has a record of this indicator"
    return result


def sort_key(result: Result) -> tuple[int, int]:
    return (-result.severity.rank, -(result.score or 0))
