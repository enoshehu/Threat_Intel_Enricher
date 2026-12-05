"""Shared plumbing for threat-intel sources: result type, HTTP with retries, rate limiting."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

import requests

from threat_intel_enricher.ioc import IOC, IOCType

USER_AGENT = "threat-intel-enricher/0.2"


@dataclass
class SourceResult:
    """What one source said about one IOC.

    ``found`` means the source holds a record for the IOC. ``data`` holds the
    normalised fields the scorer reads; each source documents its own keys.
    """

    source: str
    found: bool
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SourceResult:
        return cls(source=d["source"], found=d["found"], data=d.get("data", {}))


class SourceError(Exception):
    """A lookup failed; the IOC is reported with the error instead of a score."""


class AuthError(SourceError):
    """The API key was rejected. The source is disabled for the rest of the run."""


class QuotaError(SourceError):
    """The source kept returning 429 after all retries."""


class RateLimiter:
    """Allow at most one call per ``interval`` seconds, across threads."""

    def __init__(self, interval: float, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.interval = interval
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            delay = self._next - now
            self._next = max(now, self._next) + self.interval
        if delay > 0:
            self._sleep(delay)


class Source:
    """Base class. Subclasses set ``name``, ``supported`` and implement ``_lookup``."""

    name: str = ""
    supported: frozenset[IOCType] = frozenset()
    default_interval: float = 1.0
    max_retries: int = 3

    def __init__(self, api_key: str, *, interval: float | None = None,
                 session: requests.Session | None = None, timeout: float = 20.0,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.api_key = api_key
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", USER_AGENT)
        self.timeout = timeout
        self.limiter = RateLimiter(self.default_interval if interval is None else interval,
                                   sleep=sleep)
        self._sleep = sleep
        self.disabled_reason: str | None = None

    def supports(self, ioc: IOC) -> bool:
        return ioc.type in self.supported

    def lookup(self, ioc: IOC) -> SourceResult:
        if self.disabled_reason:
            raise SourceError(f"{self.name} disabled: {self.disabled_reason}")
        try:
            return self._lookup(ioc)
        except AuthError as exc:
            self.disabled_reason = str(exc)
            raise

    def _lookup(self, ioc: IOC) -> SourceResult:
        raise NotImplementedError

    def _get(self, url: str, *, headers: dict[str, str],
             params: dict[str, Any] | None = None) -> requests.Response | None:
        """GET with rate limiting and retries. Returns None on 404."""
        last_error = ""
        for attempt in range(self.max_retries + 1):
            self.limiter.wait()
            try:
                resp = self.session.get(url, headers=headers, params=params,
                                        timeout=self.timeout)
            except requests.RequestException as exc:
                last_error = f"network error: {exc.__class__.__name__}"
                self._sleep(2 ** attempt)
                continue

            if resp.status_code == 404:
                return None
            if resp.status_code in (401, 403):
                raise AuthError(f"{self.name} rejected the API key (HTTP {resp.status_code})")
            if resp.status_code == 429:
                last_error = "rate limited (HTTP 429)"
                self._sleep(_retry_after(resp, default=15.0 * (attempt + 1)))
                continue
            if resp.status_code >= 500:
                last_error = f"server error (HTTP {resp.status_code})"
                self._sleep(2 ** attempt)
                continue
            if resp.status_code >= 400:
                raise SourceError(f"{self.name}: HTTP {resp.status_code}")
            return resp

        if last_error.startswith("rate limited"):
            raise QuotaError(f"{self.name}: {last_error}, quota likely exhausted")
        raise SourceError(f"{self.name}: {last_error} after {self.max_retries + 1} attempts")


def _retry_after(resp: requests.Response, default: float) -> float:
    value = resp.headers.get("Retry-After", "")
    try:
        return min(float(value), 120.0)
    except ValueError:
        return default
