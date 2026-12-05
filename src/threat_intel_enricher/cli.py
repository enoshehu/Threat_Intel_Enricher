"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from threat_intel_enricher import __version__, report, scoring, stix
from threat_intel_enricher.cache import DEFAULT_TTL, Cache, default_cache_path
from threat_intel_enricher.enricher import Enricher
from threat_intel_enricher.extract import extract_file, extract_text
from threat_intel_enricher.ioc import IOC
from threat_intel_enricher.sources import KEY_ENV_VARS, SOURCE_CLASSES, sources_from_env


def read_iocs(paths: list[str], keep_ambiguous: bool = False) -> list[IOC]:
    """Extract IOCs from every input (lists, free text, .eml, .pdf, .html), deduplicated."""
    seen: set[tuple[str, str]] = set()
    iocs: list[IOC] = []
    for path in paths:
        if path == "-":
            found = extract_text(sys.stdin.read(), keep_ambiguous=keep_ambiguous)
        else:
            found = extract_file(Path(path), keep_ambiguous=keep_ambiguous)
        if found.dropped_ambiguous:
            print(f"note: {path}: skipped {len(found.dropped_ambiguous)} name(s) that may be "
                  f"files, not domains ({', '.join(found.dropped_ambiguous[:5])}). Defang them "
                  "or use --keep-ambiguous to include them.", file=sys.stderr)
        for ioc in found.iocs:
            if (ioc.type.value, ioc.value) not in seen:
                seen.add((ioc.type.value, ioc.value))
                iocs.append(ioc)
    return iocs


def cmd_extract(args: argparse.Namespace) -> int:
    try:
        iocs = read_iocs(args.inputs, args.keep_ambiguous)
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for ioc in iocs:
        note = f"  # {ioc.note}" if ioc.note else ""
        print(f"{ioc.type.value:7s} {ioc.value}{note}")
    return 0


def cmd_enrich(args: argparse.Namespace) -> int:
    names = args.sources.split(",") if args.sources else None
    sources, missing = sources_from_env(names)
    for name in missing:
        print(f"warning: {name} skipped, set {KEY_ENV_VARS[name]} to enable it", file=sys.stderr)
    if not sources:
        print("error: no API keys set. See the README's Quick start.", file=sys.stderr)
        return 2

    try:
        iocs = read_iocs(args.inputs, args.keep_ambiguous)
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    cache = None if args.no_cache else Cache(args.cache or default_cache_path(), ttl=args.cache_ttl)
    config = scoring.ScoringConfig(strategy=args.strategy)
    results = Enricher(sources, cache=cache, workers=args.workers, config=config).enrich(iocs)

    report.print_console(results, sys.stdout, verbose=args.verbose)
    if args.output:
        fmt = args.format or Path(args.output).suffix.lstrip(".") or "json"
        if fmt == "json":
            text = report.to_json(results, missing)
        elif fmt == "csv":
            text = report.to_csv(results)
        elif fmt == "stix":
            text = stix.to_json(results, args.min_severity)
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

    inputs_help = "IOC lists, alert text, reports, .eml, .pdf or .html files; - for stdin"
    ambiguous_help = "keep names like setup.zip that may be files rather than domains"

    p = sub.add_parser("extract", help="list the IOCs found in the inputs (no API keys needed)")
    p.add_argument("inputs", nargs="+", help=inputs_help)
    p.add_argument("--keep-ambiguous", action="store_true", help=ambiguous_help)
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("enrich", help="look up and score IOCs")
    p.add_argument("inputs", nargs="+", help=inputs_help)
    p.add_argument("--keep-ambiguous", action="store_true", help=ambiguous_help)
    p.add_argument("-o", "--output", help="write a report file (.json, .csv or .stix)")
    p.add_argument("--format", choices=["json", "csv", "stix"],
                   help="report format (default: from the -o extension)")
    p.add_argument("--min-severity", choices=scoring.SEVERITY_ORDER, default="MEDIUM",
                   help="lowest severity exported to STIX (default MEDIUM)")
    p.add_argument("--sources", help=f"comma-separated subset of: {', '.join(SOURCE_CLASSES)}")
    p.add_argument("--workers", type=int, default=8, help="parallel lookups (default 8)")
    p.add_argument("--cache", help="cache file (default: ~/.cache/threat-intel-enricher)")
    p.add_argument("--cache-ttl", type=int, default=DEFAULT_TTL, help="seconds (default 1 day)")
    p.add_argument("--no-cache", action="store_true", help="always query the APIs")
    p.add_argument("--strategy", choices=scoring.STRATEGIES, default="noisy_or",
                   help="how source signals combine (default noisy_or)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="show every source detail and why each score is what it is")
    p.set_defaults(func=cmd_enrich)

    add_eval_parser(sub)
    return parser


def cmd_eval_fetch(args: argparse.Namespace) -> int:
    import requests

    from threat_intel_enricher.evaluation.dataset import FEEDS, download

    failed = 0
    for name in args.feeds or list(FEEDS):
        try:
            path = download(FEEDS[name], Path(args.out))
            print(f"{name}: saved {path}")
        except (OSError, RuntimeError, requests.RequestException) as exc:
            print(f"{name}: failed: {exc}", file=sys.stderr)
            failed += 1
    return 1 if failed else 0


def cmd_eval_build(args: argparse.Namespace) -> int:
    from threat_intel_enricher.evaluation import dataset

    raw_dir = Path(args.raw_dir)
    raw = {}
    for name in dataset.FEEDS:
        matches = sorted(raw_dir.glob(f"{name}.*"))
        if matches:
            raw[name] = matches[0]
    extra = []
    for spec in args.extra or []:
        path, label, source = spec.rsplit(":", 2)
        extra.append((Path(path), label, source))
    if not raw and not extra:
        print(f"error: no feed files in {raw_dir}; run 'eval fetch' first", file=sys.stderr)
        return 2
    rows = dataset.build(raw, args.per_source, seed=args.seed, extra=extra)
    meta = {"seed": args.seed, "per_source": args.per_source,
            "feeds": {n: dataset.FEEDS[n].url for n in raw},
            "extra": [str(p) for p, _, _ in extra]}
    dataset.write(rows, Path(args.output), meta)
    print(f"wrote {len(rows)} rows to {args.output}")
    return 0


def cmd_eval_collect(args: argparse.Namespace) -> int:
    from threat_intel_enricher.evaluation import dataset, run

    sources, missing = sources_from_env()
    for name in missing:
        print(f"warning: {name} skipped, set {KEY_ENV_VARS[name]} to enable it", file=sys.stderr)
    if not sources:
        print("error: no API keys set", file=sys.stderr)
        return 2
    rows = dataset.read(Path(args.dataset))
    cache = Cache(args.cache or default_cache_path(), ttl=args.cache_ttl)
    enricher = Enricher(sources, cache=cache, workers=args.workers)
    added = run.collect(rows, enricher, Path(args.output),
                        progress=lambda d, t: print(f"  {d}/{t}", file=sys.stderr))
    print(f"collected {added} new rows into {args.output}")
    return 0


def cmd_eval_score(args: argparse.Namespace) -> int:
    from threat_intel_enricher.evaluation import run

    cfg = scoring.ScoringConfig(strategy=args.strategy)
    text = run.to_markdown(run.report(Path(args.results), cfg, max_fpr=args.max_fpr))
    if args.output:
        Path(args.output).write_text(text)
        print(f"wrote {args.output}")
    else:
        print(text)
    return 0


def add_eval_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    from threat_intel_enricher.evaluation.dataset import FEEDS

    ev = sub.add_parser("eval", help="measure scoring accuracy on labelled data")
    esub = ev.add_subparsers(dest="eval_command", required=True)

    p = esub.add_parser("fetch", help="download the public label feeds")
    p.add_argument("--out", default="data/eval/raw", help="directory (default data/eval/raw)")
    p.add_argument("--feeds", nargs="*", choices=list(FEEDS), help="subset of feeds")
    p.set_defaults(func=cmd_eval_fetch)

    p = esub.add_parser("build", help="sample a frozen labelled dataset from the feeds")
    p.add_argument("--raw-dir", default="data/eval/raw")
    p.add_argument("--per-source", type=int, default=100, help="IOCs per feed (default 100)")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--extra", action="append", metavar="FILE:LABEL:NAME",
                   help="extra labelled file, e.g. clean_hashes.txt:benign:own-software")
    p.add_argument("-o", "--output", default="data/eval/labeled.csv")
    p.set_defaults(func=cmd_eval_build)

    p = esub.add_parser("collect", help="look up every dataset row (slow, resumable)")
    p.add_argument("dataset")
    p.add_argument("-o", "--output", default="data/eval/results.jsonl")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--cache")
    p.add_argument("--cache-ttl", type=int, default=30 * 24 * 3600,
                   help="seconds (default 30 days, so a long collection never re-queries)")
    p.set_defaults(func=cmd_eval_collect)

    p = esub.add_parser("score", help="compute precision/recall from collected answers")
    p.add_argument("results")
    p.add_argument("--strategy", choices=scoring.STRATEGIES, default="noisy_or")
    p.add_argument("--max-fpr", type=float, default=0.01,
                   help="false-positive budget for the headline number (default 0.01)")
    p.add_argument("-o", "--output", help="write markdown here instead of stdout")
    p.set_defaults(func=cmd_eval_score)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))
