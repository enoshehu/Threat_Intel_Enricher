"""Command-line interface: ``ioc-enrich [FILE ...]``."""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

from . import __version__
from .enrich import Result, enrich, read_indicators, sort_key
from .scoring import Severity
from .sources import (
    OTX,
    AbuseIPDB,
    CachingTransport,
    RateLimiter,
    VirusTotal,
    fixture_transport,
    http_transport,
)

EXIT_OK, EXIT_USAGE, EXIT_THRESHOLD = 0, 1, 2
ALL_SOURCES = ("abuseipdb", "virustotal", "otx")
THRESHOLDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# Free-tier limits at the time of writing: VirusTotal 4 requests/minute.
DEFAULT_RATE = {"virustotal": 4.0}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ioc-enrich",
        description="Enrich IPs, domains, URLs and file hashes with threat intelligence "
        "and rank them by risk.",
    )
    p.add_argument("files", nargs="*", help="files with one indicator per line (default: stdin)")
    p.add_argument(
        "--demo",
        action="store_true",
        help="use bundled sample responses instead of live APIs (no keys needed)",
    )
    p.add_argument(
        "--sources",
        default=",".join(ALL_SOURCES),
        help="comma-separated subset of: " + ", ".join(ALL_SOURCES),
    )
    p.add_argument("-f", "--format", choices=("table", "json", "csv"), default="table")
    p.add_argument("-o", "--output", type=Path, help="write the report to this file")
    p.add_argument("--cache", type=Path, help="cache API answers in this JSON file")
    p.add_argument("--cache-hours", type=float, default=24.0, help="cache lifetime (default 24)")
    p.add_argument(
        "--fail-on",
        choices=THRESHOLDS,
        help="exit with status 2 if any indicator reaches this severity (for pipelines)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def build_sources(names: list[str], demo: bool, env=os.environ) -> tuple[list, list[str]]:
    sources, warnings = [], []
    key = (lambda var: "demo") if demo else env.get

    if "abuseipdb" in names:
        if key("ABUSEIPDB_API_KEY"):
            sources.append(AbuseIPDB(key("ABUSEIPDB_API_KEY")))
        else:
            warnings.append("ABUSEIPDB_API_KEY not set; AbuseIPDB skipped")
    if "virustotal" in names:
        if key("VT_API_KEY"):
            sources.append(VirusTotal(key("VT_API_KEY")))
        else:
            warnings.append("VT_API_KEY not set; VirusTotal skipped")
    if "otx" in names:
        sources.append(OTX(key("OTX_API_KEY")))
    return sources, warnings


def load_demo_fixture() -> dict:
    text = resources.files("ioc_enricher").joinpath("demo_responses.json").read_text("utf-8")
    data = json.loads(text)
    data.pop("_comment", None)
    return data


# ── Output ──────────────────────────────────────────────────────────────────


def summarise(result: Result) -> str:
    parts = []
    s = result.sources
    if s.get("abuseipdb", {}).get("found"):
        a = s["abuseipdb"]
        reports = "report" if a["total_reports"] == 1 else "reports"
        parts.append(f"AbuseIPDB {a['confidence']}% ({a['total_reports']} {reports})")
    if s.get("virustotal", {}).get("found"):
        v = s["virustotal"]
        engines = v["malicious"] + v["suspicious"] + v["harmless"] + v["undetected"]
        text = f"VT {v['malicious']}/{engines}"
        if v.get("threat_label"):
            text += f" {v['threat_label']}"
        parts.append(text)
    if s.get("otx", {}).get("found"):
        o = s["otx"]
        tags = f" [{', '.join(o['tags'][:3])}]" if o["tags"] else ""
        noun = "pulse" if o["pulse_count"] == 1 else "pulses"
        parts.append(f"OTX {o['pulse_count']} {noun}{tags}")
    if result.note:
        parts.append(result.note)
    parts.extend(result.errors)
    return " · ".join(parts)


def render_table(results: list[Result]) -> str:
    lines = [f"{'SCORE':>5}  {'SEVERITY':<9} {'TYPE':<7} {'INDICATOR':<42} EVIDENCE"]
    for r in results:
        score = "-" if r.score is None else str(r.score)
        indicator = r.ioc.value if len(r.ioc.value) <= 42 else r.ioc.value[:39] + "..."
        severity, kind = r.severity.value, r.ioc.type.value
        lines.append(f"{score:>5}  {severity:<9} {kind:<7} {indicator:<42} {summarise(r)}")
    return "\n".join(lines)


def render_json(results: list[Result], sources: list) -> str:
    counts: dict[str, int] = {}
    for r in results:
        counts[r.severity.value] = counts.get(r.severity.value, 0) + 1
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": f"ioc-enricher {__version__}",
        "sources": [s.name for s in sources],
        "summary": {"indicators": len(results), "by_severity": counts},
        "results": [r.to_dict() for r in results],
    }
    return json.dumps(report, indent=2)


def render_csv(results: list[Result]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["indicator", "type", "score", "severity", "coverage", "evidence"])
    for r in results:
        writer.writerow(
            [r.ioc.value, r.ioc.type.value, r.score, r.severity.value, r.coverage, summarise(r)]
        )
    return buffer.getvalue()


# ── Entry point ─────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None, stdin=None, env=os.environ) -> int:
    args = build_parser().parse_args(argv)
    stdin = stdin or sys.stdin

    names = [n.strip() for n in args.sources.split(",") if n.strip()]
    unknown = sorted(set(names) - set(ALL_SOURCES))
    if unknown:
        print(f"error: unknown source(s): {', '.join(unknown)}", file=sys.stderr)
        return EXIT_USAGE

    sources, warnings = build_sources(names, args.demo, env)
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    if args.demo:
        transport = fixture_transport(load_demo_fixture())
        print("demo mode: using bundled sample responses, not live data", file=sys.stderr)
    else:
        transport = http_transport(RateLimiter(DEFAULT_RATE))

    cache = None
    if args.cache and not args.demo:
        cache = CachingTransport(transport, args.cache, args.cache_hours * 3600)
        transport = cache

    try:
        if args.files:
            lines: list[str] = []
            for name in args.files:
                lines.extend(Path(name).read_text(encoding="utf-8").splitlines())
        else:
            lines = stdin.read().splitlines()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    indicators = read_indicators(lines)
    results = sorted((enrich(i, sources, transport) for i in indicators), key=sort_key)

    if cache:
        cache.save()

    if args.format == "json":
        output = render_json(results, sources)
    elif args.format == "csv":
        output = render_csv(results)
    else:
        output = render_table(results)

    if args.output:
        args.output.write_text(output + ("" if output.endswith("\n") else "\n"), encoding="utf-8")
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        print(output)

    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(r.severity.rank >= threshold for r in results):
            return EXIT_THRESHOLD
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
