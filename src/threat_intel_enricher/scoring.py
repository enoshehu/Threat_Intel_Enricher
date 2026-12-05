"""Turn source answers into a 0-100 risk score and a severity band."""

from __future__ import annotations

from dataclasses import dataclass, field

from threat_intel_enricher.sources.base import SourceResult

SEVERITY_BANDS = [(20, "CLEAN"), (50, "LOW"), (75, "MEDIUM"), (90, "HIGH"), (100, "CRITICAL")]
SEVERITY_ORDER = ["CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

WEIGHTS = {"abuseipdb": 0.4, "virustotal": 0.4, "otx": 0.2}


def severity_for(score: int) -> str:
    for upper, name in SEVERITY_BANDS:
        if score <= upper:
            return name
    return "CRITICAL"


@dataclass
class Score:
    score: int
    severity: str
    explanation: list[str] = field(default_factory=list)


def signal(result: SourceResult) -> float:
    d = result.data
    if result.source == "abuseipdb":
        return float(d["abuse_confidence"]) / 100
    if result.source == "virustotal":
        total = d["malicious"] + d["suspicious"] + d["harmless"] + d["undetected"]
        return (d["malicious"] + 0.5 * d["suspicious"]) / total if total else 0.0
    if result.source == "otx":
        return min(d["pulse_count"] / 10, 1.0)
    return 0.0


def score(results: list[SourceResult]) -> Score | None:
    """Weighted mean over the sources that hold a record. None if none do."""
    with_record = [r for r in results if r.found]
    if not with_record:
        return None
    total_weight = sum(WEIGHTS.get(r.source, 0.0) for r in with_record)
    value = sum(WEIGHTS.get(r.source, 0.0) * signal(r) for r in with_record) / total_weight
    points = round(value * 100)
    return Score(points, severity_for(points))
