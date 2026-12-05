"""Precision, recall and false-positive rate across score thresholds."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class Sample:
    malicious: bool
    score: int | None  # None: no source had a record
    source: str = ""
    type: str = ""


@dataclass(frozen=True)
class Point:
    threshold: int
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0


def at_threshold(samples: list[Sample], threshold: int) -> Point:
    """An IOC is flagged when it has a score and score >= threshold.

    Unscored IOCs count as not flagged: in a real queue, "no data" is not escalated.
    """
    tp = fp = tn = fn = 0
    for s in samples:
        flagged = s.score is not None and s.score >= threshold
        if s.malicious:
            tp, fn = (tp + 1, fn) if flagged else (tp, fn + 1)
        else:
            fp, tn = (fp + 1, tn) if flagged else (fp, tn + 1)
    return Point(threshold, tp, fp, tn, fn)


def sweep(samples: list[Sample]) -> list[Point]:
    return [at_threshold(samples, t) for t in range(1, 101)]


def recall_at_fpr(samples: list[Sample], max_fpr: float) -> Point | None:
    """The lowest threshold (best recall) whose false-positive rate is within max_fpr."""
    for p in sweep(samples):
        if p.fpr <= max_fpr:
            return p
    return None


def best_f1(samples: list[Sample]) -> Point:
    return max(sweep(samples), key=lambda p: (p.f1, -p.threshold))


def coverage(samples: list[Sample]) -> dict[str, float]:
    """Share of each feed that any source had a record for."""
    total: dict[str, int] = defaultdict(int)
    scored: dict[str, int] = defaultdict(int)
    for s in samples:
        total[s.source] += 1
        scored[s.source] += s.score is not None
    return {k: scored[k] / total[k] for k in sorted(total)}
