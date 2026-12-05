"""Turn source answers into a 0-100 risk score, a severity band and an explanation.

Design rules (see docs/scoring.md for the reasoning):

1. A source with no record for an IOC contributes nothing. Absence of evidence
   is not evidence of benign, and it must not drag a score down.
2. Each source with a record gives a *signal* in [0, 1] and has a
   *reliability* in [0, 1]: how much a full-strength signal from it is worth.
3. Two strategies combine the signals:
     noisy_or       1 - product(1 - reliability * signal). One strong source is
                    enough to raise the score; agreeing sources push it higher.
     weighted_mean  sum(reliability * signal) / sum(reliability). Disagreeing
                    sources average out.
   Which one is better is an empirical question, answered by `eval score`.
4. If any source says the IOC is allowlisted, the score is capped (default 50,
   the top of LOW). Allowlisted infrastructure still gets abused, so it is a
   cap, not a zero.

Every default number below is a starting point, not a tuned value. Tune it
against labelled data with `threat-intel-enricher eval score`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from threat_intel_enricher.ioc import HASH_TYPES, IOCType
from threat_intel_enricher.sources.base import SourceResult

SEVERITY_BANDS = [(20, "CLEAN"), (50, "LOW"), (75, "MEDIUM"), (90, "HIGH"), (100, "CRITICAL")]
SEVERITY_ORDER = ["CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEVERITY_FLOOR = {"CLEAN": 0, "LOW": 21, "MEDIUM": 51, "HIGH": 76, "CRITICAL": 91}
STRATEGIES = ("noisy_or", "weighted_mean")


def severity_for(score: int) -> str:
    for upper, name in SEVERITY_BANDS:
        if score <= upper:
            return name
    return "CRITICAL"


@dataclass(frozen=True)
class ScoringConfig:
    strategy: str = "noisy_or"
    reliability: dict[str, float] = field(default_factory=lambda: {
        "abuseipdb": 0.9, "virustotal": 0.9, "otx": 0.6,
    })
    # VirusTotal engines flagging an IOC before its signal saturates at 1.0.
    # Files get flagged by many engines when bad; IPs and domains by few.
    vt_saturation_files: float = 10.0
    vt_saturation_other: float = 5.0
    # OTX pulses before the signal saturates.
    otx_saturation: float = 10.0
    allowlist_cap: int = 50

    def __post_init__(self) -> None:
        if self.strategy not in STRATEGIES:
            raise ValueError(f"strategy must be one of {STRATEGIES}")


@dataclass
class Score:
    score: int
    severity: str
    explanation: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)  # sources that had a record


def _signal(result: SourceResult, ioc_type: IOCType, cfg: ScoringConfig) -> tuple[float, str]:
    d = result.data
    if result.source == "abuseipdb":
        s = d["abuse_confidence"] / 100
        return s, (f"AbuseIPDB confidence {d['abuse_confidence']}/100 "
                   f"({d['total_reports']} reports, {d['distinct_reporters']} reporters)")
    if result.source == "virustotal":
        sat = cfg.vt_saturation_files if ioc_type in HASH_TYPES else cfg.vt_saturation_other
        flagged = d["malicious"] + 0.5 * d["suspicious"]
        engines = d["malicious"] + d["suspicious"] + d["harmless"] + d["undetected"]
        return min(flagged / sat, 1.0), (f"VirusTotal {d['malicious']} malicious + "
                                         f"{d['suspicious']} suspicious of {engines} engines "
                                         f"(saturates at {sat:g})")
    if result.source == "otx":
        if d["allowlisted"]:
            return 0.0, f"OTX allowlisted ({', '.join(d['validation'])})"
        return (min(d["pulse_count"] / cfg.otx_saturation, 1.0),
                f"OTX {d['pulse_count']} pulses (saturates at {cfg.otx_saturation:g})")
    return 0.0, f"{result.source}: no scoring rule"


def _allowlisted_by(results: list[SourceResult]) -> list[str]:
    names = []
    for r in results:
        if r.source == "abuseipdb" and r.data.get("is_whitelisted"):
            names.append("AbuseIPDB")
        if r.source == "otx" and r.data.get("allowlisted"):
            names.append("OTX")
    return names


def score(results: list[SourceResult], ioc_type: IOCType,
          cfg: ScoringConfig | None = None) -> Score | None:
    """Score one IOC from its source answers. None when no source has a record."""
    cfg = cfg or ScoringConfig()
    evidence = [r for r in results if r.found]
    if not evidence:
        return None

    explanation = []
    weighted: list[tuple[float, float]] = []  # (reliability, signal)
    for r in evidence:
        sig, why = _signal(r, ioc_type, cfg)
        rel = cfg.reliability.get(r.source, 0.0)
        weighted.append((rel, sig))
        explanation.append(f"{why} -> signal {sig:.2f} x reliability {rel:.2f}")
    for r in results:
        if not r.found:
            explanation.append(f"{r.source}: no record (not counted)")

    if cfg.strategy == "noisy_or":
        miss = 1.0
        for rel, sig in weighted:
            miss *= 1 - rel * sig
        value = 1 - miss
    else:
        total = sum(rel for rel, _ in weighted)
        value = sum(rel * sig for rel, sig in weighted) / total if total else 0.0

    points = min(round(value * 100), 100)
    explanation.append(f"{cfg.strategy} combination -> {points}")

    allowlisted = _allowlisted_by(evidence)
    if allowlisted and points > cfg.allowlist_cap:
        points = cfg.allowlist_cap
        explanation.append(f"allowlisted by {', '.join(allowlisted)} -> capped at {points}")

    return Score(points, severity_for(points), explanation, [r.source for r in evidence])
