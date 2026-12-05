"""Collect source answers for a labelled dataset, then score them offline.

Collection is the slow, quota-bound step (VirusTotal's free tier allows 500
lookups a day), so it is separate and resumable: answers are appended to a
JSONL file and rows already in it are skipped on the next run. Scoring reads
that file only, so comparing strategies or tuning numbers costs no API calls.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from threat_intel_enricher import scoring
from threat_intel_enricher.enricher import Enricher
from threat_intel_enricher.evaluation import metrics
from threat_intel_enricher.evaluation.dataset import Row
from threat_intel_enricher.ioc import IOC, IOCType
from threat_intel_enricher.sources.base import SourceResult

CAVEATS = [
    ("Malicious labels come from abuse.ch. VirusTotal and OTX ingest abuse.ch data, so "
     "recall here is an upper bound: the scorer may partly be reading the answer key."),
    ("Benign labels are popular domains (Tranco). Popular is not the same as clean, so the "
     "false-positive rate is slightly pessimistic."),
    ("Only domains have benign samples unless extra benign files were added, so the "
     "false-positive rate says nothing about IPs or hashes on its own."),
    "Scores reflect what the sources knew on the collection date, not today.",
]


def _done(path: Path) -> set[tuple[str, str]]:
    if not path.exists():
        return set()
    with path.open() as f:
        return {(r["type"], r["value"]) for r in map(json.loads, f) if r}


def collect(rows: list[Row], enricher: Enricher, out: Path, batch: int = 20,
            progress: Callable[[int, int], None] | None = None) -> int:
    """Look up every row not yet in ``out``. Returns how many were added."""
    done = _done(out)
    todo = [r for r in rows if (r.type, r.value) not in done]
    added = 0
    for start in range(0, len(todo), batch):
        chunk = todo[start:start + batch]
        results = enricher.enrich([IOC(r.value, IOCType(r.type)) for r in chunk])
        by_key = {(res.ioc.type.value, res.ioc.value): res for res in results}
        with out.open("a") as f:
            for row in chunk:
                res = by_key[(row.type, row.value)]
                f.write(json.dumps({
                    "value": row.value, "type": row.type, "label": row.label,
                    "source": row.source,
                    "answers": {k: v.to_dict() for k, v in res.sources.items()},
                    "errors": res.errors,
                }) + "\n")
        added += len(chunk)
        if progress:
            progress(added, len(todo))
    return added


def load_samples(path: Path, cfg: scoring.ScoringConfig) -> tuple[list[metrics.Sample], int]:
    """Re-score collected answers. Rows with any lookup error are left out and counted."""
    samples = []
    errored = 0
    with path.open() as f:
        for line in f:
            r = json.loads(line)
            if r["errors"]:
                errored += 1
                continue
            answers = [SourceResult.from_dict(a) for a in r["answers"].values()]
            verdict = scoring.score(answers, IOCType(r["type"]), cfg)
            samples.append(metrics.Sample(r["label"] == "malicious",
                                          verdict.score if verdict else None,
                                          r["source"], r["type"]))
    return samples, errored


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def report(path: Path, cfg: scoring.ScoringConfig, max_fpr: float = 0.01) -> dict[str, Any]:
    """Metrics for the configured strategy, plus a side-by-side of every strategy."""
    samples, errored = load_samples(path, cfg)
    n_mal = sum(s.malicious for s in samples)
    bands = {name: metrics.at_threshold(samples, floor)
             for name, floor in scoring.SEVERITY_FLOOR.items() if floor > 0}
    comparison = {}
    for strategy in scoring.STRATEGIES:
        other, _ = load_samples(path, replace(cfg, strategy=strategy))
        comparison[strategy] = (metrics.recall_at_fpr(other, max_fpr), metrics.best_f1(other))
    return {
        "samples": samples, "errored": errored, "malicious": n_mal,
        "benign": len(samples) - n_mal, "bands": bands,
        "at_fpr": metrics.recall_at_fpr(samples, max_fpr), "best_f1": metrics.best_f1(samples),
        "coverage": metrics.coverage(samples), "comparison": comparison, "max_fpr": max_fpr,
        "config": cfg,
    }


def to_markdown(r: dict[str, Any]) -> str:
    out = ["# Scoring evaluation", ""]
    out.append(f"Samples: {r['malicious']} malicious, {r['benign']} benign "
               f"({r['errored']} left out because a lookup failed). "
               f"Strategy: `{r['config'].strategy}`.")
    out += ["", "## At the severity bands", "",
            "| flagged at | threshold | precision | recall | false-positive rate |",
            "|---|---|---|---|---|"]
    for name, p in r["bands"].items():
        out.append(f"| {name} or worse | {p.threshold} | {_pct(p.precision)} | "
                   f"{_pct(p.recall)} | {_pct(p.fpr)} |")
    p = r["at_fpr"]
    out += ["", "## Headline", ""]
    if p:
        out.append(f"Recall at false-positive rate <= {_pct(r['max_fpr'])}: **{_pct(p.recall)}** "
                   f"(threshold {p.threshold}).")
    else:
        out.append(f"No threshold keeps the false-positive rate under {_pct(r['max_fpr'])}.")
    b = r["best_f1"]
    out.append(f"Best F1: {b.f1:.3f} at threshold {b.threshold} "
               f"(precision {_pct(b.precision)}, recall {_pct(b.recall)}).")
    out += ["", "## Strategy comparison", "",
            f"| strategy | recall at FPR <= {_pct(r['max_fpr'])} | threshold | best F1 |",
            "|---|---|---|---|"]
    for name, (at, best) in r["comparison"].items():
        recall = _pct(at.recall) if at else "n/a"
        threshold = str(at.threshold) if at else "n/a"
        out.append(f"| {name} | {recall} | {threshold} | {best.f1:.3f} |")
    out += ["", "## Coverage (share of each feed any source knew)", "",
            "| feed | coverage |", "|---|---|"]
    out += [f"| {k} | {_pct(v)} |" for k, v in r["coverage"].items()]
    out += ["", "## Caveats", ""] + [f"- {c}" for c in CAVEATS] + [""]
    return "\n".join(out)
