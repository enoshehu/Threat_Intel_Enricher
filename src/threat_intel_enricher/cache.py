"""SQLite cache of source answers, so re-runs don't burn API quota."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from threat_intel_enricher.sources.base import SourceResult

DEFAULT_TTL = 24 * 3600


def default_cache_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "threat-intel-enricher" / "cache.sqlite3"


class Cache:
    """Answers keyed by (source, ioc type, value). Failed lookups are never cached."""

    def __init__(self, path: Path | str, ttl: int = DEFAULT_TTL) -> None:
        self.ttl = ttl
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS answers ("
                " source TEXT, ioc_type TEXT, value TEXT, fetched_at REAL, result TEXT,"
                " PRIMARY KEY (source, ioc_type, value))"
            )
            self._db.commit()

    def get(self, source: str, ioc_type: str, value: str) -> SourceResult | None:
        with self._lock:
            row = self._db.execute(
                "SELECT fetched_at, result FROM answers"
                " WHERE source = ? AND ioc_type = ? AND value = ?",
                (source, ioc_type, value),
            ).fetchone()
        if row is None or time.time() - row[0] > self.ttl:
            return None
        return SourceResult.from_dict(json.loads(row[1]))

    def put(self, ioc_type: str, value: str, result: SourceResult) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO answers VALUES (?, ?, ?, ?, ?)",
                (result.source, ioc_type, value, time.time(), json.dumps(result.to_dict())),
            )
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()
