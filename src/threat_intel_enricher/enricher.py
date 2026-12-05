"""Look IOCs up in every source that supports them, then score them."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from threat_intel_enricher import scoring
from threat_intel_enricher.cache import Cache
from threat_intel_enricher.ioc import IOC, IOCType
from threat_intel_enricher.sources.base import Source, SourceError, SourceResult


@dataclass
class EnrichmentResult:
    ioc: IOC
    status: str  # scored | no_data | not_checked | non_routable | unknown | error
    score: int = 0
    severity: str = ""
    explanation: list[str] = field(default_factory=list)
    sources: dict[str, SourceResult] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc": self.ioc.value,
            "type": self.ioc.type.value,
            "status": self.status,
            "risk_score": self.score,
            "severity": self.severity,
            "note": self.ioc.note,
            "explanation": self.explanation,
            "sources": {name: r.to_dict() for name, r in self.sources.items()},
            "errors": self.errors,
        }


class Enricher:
    def __init__(self, sources: list[Source], cache: Cache | None = None,
                 workers: int = 8, config: scoring.ScoringConfig | None = None) -> None:
        self.sources = sources
        self.config = config or scoring.ScoringConfig()
        self.cache = cache
        self.workers = workers

    def _query(self, source: Source, ioc: IOC) -> SourceResult | str:
        """One lookup. Returns the result, or an error message string."""
        if self.cache:
            cached = self.cache.get(source.name, ioc.type.value, ioc.value)
            if cached is not None:
                return cached
        try:
            result = source.lookup(ioc)
        except SourceError as exc:
            return str(exc)
        if self.cache:
            self.cache.put(ioc.type.value, ioc.value, result)
        return result

    def enrich(self, iocs: list[IOC]) -> list[EnrichmentResult]:
        results = [EnrichmentResult(ioc, status="") for ioc in iocs]
        jobs = []
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for res in results:
                if res.ioc.type == IOCType.UNKNOWN:
                    res.status = "unknown"
                    continue
                if not res.ioc.routable:
                    res.status = "non_routable"
                    continue
                supporting = [s for s in self.sources if s.supports(res.ioc)]
                if not supporting:
                    res.status = "not_checked"
                for source in supporting:
                    jobs.append((res, source, pool.submit(self._query, source, res.ioc)))
            for res, source, future in jobs:
                answer = future.result()
                if isinstance(answer, str):
                    res.errors[source.name] = answer
                else:
                    res.sources[source.name] = answer

        for res in results:
            if res.status:
                continue
            verdict = scoring.score(list(res.sources.values()), res.ioc.type, self.config)
            if verdict is not None:
                res.status, res.score, res.severity = "scored", verdict.score, verdict.severity
                res.explanation = verdict.explanation
            elif res.errors and not res.sources:
                res.status = "error"
            else:
                res.status = "no_data"
        return sorted(results, key=lambda r: r.score, reverse=True)
