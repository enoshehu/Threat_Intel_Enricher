"""Build a frozen, labelled IOC dataset from public feeds.

Malicious labels: abuse.ch feeds (Feodo Tracker C2 IPs, URLhaus URLs,
MalwareBazaar SHA256 hashes). Benign labels: top domains from the Tranco list.

Known weaknesses, also printed in every evaluation report:
- VirusTotal and OTX ingest abuse.ch data, so recall measured on abuse.ch
  labels is an upper bound (the scorer may be partly reading the answer key).
- Popular domains are not guaranteed clean (shared hosting, abused cloud
  services), so the false-positive rate is slightly pessimistic.
- There is no good public benign list for IPs or hashes. Add your own with
  ``--extra FILE:benign:NAME`` (e.g. hashes of software you know is clean).
"""

from __future__ import annotations

import csv
import io
import json
import os
import random
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import requests

from threat_intel_enricher.ioc import IOCType, classify


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    label: str  # malicious | benign
    ioc_type: IOCType


FEEDS = {
    "feodo": Feed("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
                  "malicious", IOCType.IPV4),
    "urlhaus": Feed("urlhaus", "https://urlhaus.abuse.ch/downloads/text_recent/",
                    "malicious", IOCType.URL),
    "malwarebazaar": Feed("malwarebazaar", "https://bazaar.abuse.ch/export/txt/sha256/recent/",
                          "malicious", IOCType.SHA256),
    "tranco": Feed("tranco", "https://tranco-list.eu/top-1m.csv.zip", "benign", IOCType.DOMAIN),
}


@dataclass(frozen=True)
class Row:
    value: str
    type: str
    label: str
    source: str


def download(feed: Feed, dest_dir: Path, timeout: float = 60.0) -> Path:
    """Fetch one feed into dest_dir. abuse.ch may require a free Auth-Key."""
    headers = {"User-Agent": "threat-intel-enricher/0.2"}
    if "abuse.ch" in feed.url and os.environ.get("ABUSECH_AUTH_KEY"):
        headers["Auth-Key"] = os.environ["ABUSECH_AUTH_KEY"]
    resp = requests.get(feed.url, headers=headers, timeout=timeout)
    if resp.status_code in (401, 403):
        raise RuntimeError(f"{feed.name}: HTTP {resp.status_code}. abuse.ch may need a free "
                           "Auth-Key in ABUSECH_AUTH_KEY, or download the file by hand.")
    resp.raise_for_status()
    dest_dir.mkdir(parents=True, exist_ok=True)
    suffix = ".zip" if feed.url.endswith(".zip") else ".txt"
    path = dest_dir / f"{feed.name}{suffix}"
    path.write_bytes(resp.content)
    return path


def _read_text(path: Path) -> str:
    data = path.read_bytes()
    if data[:2] == b"PK":  # zip archive: read its first member
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            data = zf.read(zf.namelist()[0])
    return data.decode("utf-8", errors="replace")


def parse_feed(feed: Feed, path: Path, limit: int | None = None) -> list[str]:
    """Return normalised values of the feed's IOC type, in file order, deduplicated.

    Format-tolerant on purpose: every comma-separated field of every non-comment
    line is tried, so header rows and column order changes don't break it.
    """
    values: list[str] = []
    seen: set[str] = set()
    for line in _read_text(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = [line] if feed.ioc_type == IOCType.URL else next(csv.reader([line]))
        for field in fields:
            ioc = classify(field.strip().strip('"'))
            if ioc.type == feed.ioc_type and ioc.routable and ioc.value not in seen:
                seen.add(ioc.value)
                values.append(ioc.value)
                break
        if limit and len(values) >= limit:
            break
    return values


def build(raw: dict[str, Path], per_source: int, seed: int = 42,
          tranco_top: int = 10_000, extra: list[tuple[Path, str, str]] | None = None
          ) -> list[Row]:
    """Sample ``per_source`` IOCs from each feed (and each extra file)."""
    rng = random.Random(seed)
    rows: list[Row] = []
    for name, path in raw.items():
        feed = FEEDS[name]
        pool = parse_feed(feed, path, limit=tranco_top if name == "tranco" else None)
        for value in rng.sample(pool, min(per_source, len(pool))):
            rows.append(Row(value, feed.ioc_type.value, feed.label, name))
    for path, label, source in extra or []:
        if label not in ("malicious", "benign"):
            raise ValueError(f"label must be malicious or benign, got {label!r}")
        candidates: list[tuple[str, str]] = []
        for line in _read_text(path).splitlines():
            ioc = classify(line.strip())
            if line.strip() and not line.startswith("#") and ioc.routable:
                candidates.append((ioc.value, ioc.type.value))
        for value, ioc_type in rng.sample(candidates, min(per_source, len(candidates))):
            rows.append(Row(value, ioc_type, label, source))
    return rows


def write(rows: list[Row], path: Path, meta: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["value", "type", "label", "source"])
        writer.writeheader()
        writer.writerows(asdict(r) for r in rows)
    meta = {"built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "rows": len(rows), **meta}
    path.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2))


def read(path: Path) -> list[Row]:
    with path.open(newline="") as f:
        return [Row(**r) for r in csv.DictReader(f)]
