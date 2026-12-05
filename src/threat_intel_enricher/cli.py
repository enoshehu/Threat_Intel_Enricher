"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from threat_intel_enricher import __version__, report
from threat_intel_enricher.cache import DEFAULT_TTL, Cache, default_cache_path
from threat_intel_enricher.enricher import Enricher
from threat_intel_enricher.ioc import IOC, classify
from threat_intel_enricher.sources import KEY_ENV_VARS, SOURCE_CLASSES, sources_from_env


def read_iocs(paths: list[str]) -> list[IOC]:
    """One IOC per line; blank lines and lines starting with # are ignored."""
    seen: set[tuple[str, str]] = set()
    iocs: list[IOC] = []
    for path in paths:
        text = sys.stdin.read() if path == "-" else Path(path).read_text(errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ioc = classify(line)
            if (ioc.type.value, ioc.value) not in seen:
                seen.add((ioc.type.value, ioc.value))
                iocs.append(ioc)
    return iocs


def cmd_enrich(args: argparse.Namespace) -> int:
    names = args.sources.split(",") if args.sources else None
    sources, missing = sources_from_env(names)
    for name in missing:
        print(f"warning: {name} skipped, set {KEY_ENV_VARS[name]} to enable it", file=sys.stderr)
    if not sources:
        print("error: no API keys set. See the README's Quick start.", file=sys.stderr)
        return 2

    try:
        iocs = read_iocs(args.inputs)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    cache = None if args.no_cache else Cache(args.cache or default_cache_path(), ttl=args.cache_ttl)
    results = Enricher(sources, cache=cache, workers=args.workers).enrich(iocs)

    report.print_console(results, sys.stdout, verbose=args.verbose)
    if args.output:
        fmt = args.format or Path(args.output).suffix.lstrip(".") or "json"
        if fmt == "json":
            text = report.to_json(results, missing)
        elif fmt == "csv":
            text = report.to_csv(results)
        else:
            print(f"error: unknown output format {fmt!r}", file=sys.stderr)
            return 2
        Path(args.output).write_text(text)
        print(f"\nReport written to {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat-intel-enricher",
        description="Enrich and risk-score IOCs against AbuseIPDB, VirusTotal and OTX.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("enrich", help="look up and score IOCs")
    p.add_argument("inputs", nargs="+", help="input files, or - for stdin")
    p.add_argument("-o", "--output", help="write a report file (.json or .csv)")
    p.add_argument("--format", choices=["json", "csv"], help="report format (default: from -o)")
    p.add_argument("--sources", help=f"comma-separated subset of: {', '.join(SOURCE_CLASSES)}")
    p.add_argument("--workers", type=int, default=8, help="parallel lookups (default 8)")
    p.add_argument("--cache", help="cache file (default: ~/.cache/threat-intel-enricher)")
    p.add_argument("--cache-ttl", type=int, default=DEFAULT_TTL, help="seconds (default 1 day)")
    p.add_argument("--no-cache", action="store_true", help="always query the APIs")
    p.add_argument("-v", "--verbose", action="store_true", help="show every detail")
    p.set_defaults(func=cmd_enrich)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))
