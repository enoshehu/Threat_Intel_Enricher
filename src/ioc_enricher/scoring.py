"""Combine per-source verdicts into one 0–100 risk score and a severity band."""

from __future__ import annotations

from enum import Enum

from .sources import Verdict


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    CLEAN = "CLEAN"
    NO_DATA = "NO_DATA"  # no source knew the indicator
    SKIPPED = "SKIPPED"  # private/reserved IP, never sent to third parties
    INVALID = "INVALID"  # could not be classified
    ERROR = "ERROR"  # every applicable source failed

    @property
    def rank(self) -> int:
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]
        return len(order) - order.index(self.value) if self.value in order else 0


# A single source on its own can push an indicator to at most this share of the scale
# (80 = HIGH). Reaching CRITICAL requires corroboration from more than one source.
SINGLE_SOURCE_CAP = 0.8


def band(score: int) -> Severity:
    if score >= 91:
        return Severity.CRITICAL
    if score >= 76:
        return Severity.HIGH
    if score >= 51:
        return Severity.MEDIUM
    if score >= 21:
        return Severity.LOW
    return Severity.CLEAN


def risk_score(verdicts: list[Verdict]) -> tuple[int, Severity]:
    """Weighted average over the sources that answered, with a single-source floor.

    * Weights are re-normalised over the sources that actually returned data. A file
      hash cannot be checked in AbuseIPDB, so it must not lose 40 points for that.
    * A plain average lets one strong signal be diluted by sources that simply have
      no record yet (a fresh C2 address often has AbuseIPDB reports but no VirusTotal
      detections). The floor keeps such indicators visible without letting one source
      declare a CRITICAL on its own.
    """
    if not verdicts:
        raise ValueError("risk_score needs at least one verdict")

    total_weight = sum(v.weight for v in verdicts)
    average = sum(v.weight * v.malicious for v in verdicts) / total_weight
    strongest = max(v.malicious for v in verdicts) * SINGLE_SOURCE_CAP
    combined = max(average, strongest)

    corroborating = sum(1 for v in verdicts if v.malicious > 0)
    if corroborating < 2:
        combined = min(combined, SINGLE_SOURCE_CAP)

    score = round(100 * combined)
    return score, band(score)
