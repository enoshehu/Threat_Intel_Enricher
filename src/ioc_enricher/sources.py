"""Threat-intelligence sources.

Each source does two separate things:

* ``request(ioc)`` builds the HTTP request for one indicator.
* ``parse(payload)`` turns the JSON answer into a normalised ``Verdict``.

Fetching is delegated to a *transport*. The live transport calls the real API; the demo
transport replays recorded responses. Both go through the same parsers, so demo mode
exercises the same code paths as a live run.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from . import __version__
from .ioc import IOC, IOCType

USER_AGENT = f"ioc-enricher/{__version__}"


class SourceError(Exception):
    """A source could not answer (network failure, bad key, quota exceeded, ...)."""


@dataclass(frozen=True)
class Request:
    url: str
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Verdict:
    source: str
    weight: float
    malicious: float  # 0.0 (no evidence) .. 1.0 (strong evidence)
    details: dict[str, Any]


# A transport receives (source name, indicator, request) and returns parsed JSON,
# or None when the source has no record of the indicator.
Transport = Callable[[str, IOC, Request], "dict[str, Any] | None"]


class Source(Protocol):
    name: str
    weight: float

    def supports(self, ioc: IOC) -> bool: ...
    def request(self, ioc: IOC) -> Request: ...
    def parse(self, payload: dict[str, Any]) -> Verdict: ...


def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))


class AbuseIPDB:
    """Crowd-sourced abuse reports for IP addresses. https://docs.abuseipdb.com"""

    name = "abuseipdb"
    weight = 0.4

    def __init__(self, api_key: str, max_age_days: int = 90):
        self.api_key = api_key
        self.max_age_days = max_age_days

    def supports(self, ioc: IOC) -> bool:
        return ioc.type.is_ip

    def request(self, ioc: IOC) -> Request:
        query = urllib.parse.urlencode({"ipAddress": ioc.value, "maxAgeInDays": self.max_age_days})
        return Request(
            url=f"https://api.abuseipdb.com/api/v2/check?{query}",
            headers={"Key": self.api_key, "Accept": "application/json"},
        )

    def parse(self, payload: dict[str, Any]) -> Verdict:
        data = payload.get("data", {})
        confidence = int(data.get("abuseConfidenceScore", 0))
        return Verdict(
            source=self.name,
            weight=self.weight,
            malicious=_clamp(confidence / 100),
            details={
                "confidence": confidence,
                "total_reports": data.get("totalReports", 0),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
                "last_reported": data.get("lastReportedAt"),
            },
        )


class VirusTotal:
    """Multi-engine verdicts for files, URLs, domains and IPs. https://docs.virustotal.com"""

    name = "virustotal"
    weight = 0.4
    # Number of weighted engine detections treated as conclusive. Ten independent
    # engines flagging an indicator is strong evidence, even if 60 others did not.
    saturation = 10

    _PATHS = {
        IOCType.IPV4: "ip_addresses",
        IOCType.IPV6: "ip_addresses",
        IOCType.DOMAIN: "domains",
        IOCType.URL: "urls",
        IOCType.MD5: "files",
        IOCType.SHA1: "files",
        IOCType.SHA256: "files",
    }

    def __init__(self, api_key: str):
        self.api_key = api_key

    def supports(self, ioc: IOC) -> bool:
        return ioc.type in self._PATHS

    @staticmethod
    def url_id(url: str) -> str:
        """VirusTotal identifies URLs by their unpadded URL-safe base64 encoding."""
        return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    def request(self, ioc: IOC) -> Request:
        key = self.url_id(ioc.value) if ioc.type is IOCType.URL else ioc.value
        return Request(
            url=f"https://www.virustotal.com/api/v3/{self._PATHS[ioc.type]}/{key}",
            headers={"x-apikey": self.api_key, "Accept": "application/json"},
        )

    def parse(self, payload: dict[str, Any]) -> Verdict:
        attributes = payload.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        details: dict[str, Any] = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
        }
        label = attributes.get("popular_threat_classification", {}).get("suggested_threat_label")
        if label:
            details["threat_label"] = label
        return Verdict(
            source=self.name,
            weight=self.weight,
            malicious=_clamp((malicious + 0.5 * suspicious) / self.saturation),
            details=details,
        )


class OTX:
    """AlienVault Open Threat Exchange community pulses. https://otx.alienvault.com/api"""

    name = "otx"
    weight = 0.2
    saturation = 10  # pulses

    _TYPES = {
        IOCType.IPV4: "IPv4",
        IOCType.IPV6: "IPv6",
        IOCType.DOMAIN: "domain",
        IOCType.URL: "url",
        IOCType.MD5: "file",
        IOCType.SHA1: "file",
        IOCType.SHA256: "file",
    }

    def __init__(self, api_key: str | None = None):
        # The "general" section works without a key, but keyed requests get higher limits.
        self.api_key = api_key

    def supports(self, ioc: IOC) -> bool:
        return ioc.type in self._TYPES

    def request(self, ioc: IOC) -> Request:
        value = urllib.parse.quote(ioc.value, safe="")
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["X-OTX-API-KEY"] = self.api_key
        return Request(
            url=f"https://otx.alienvault.com/api/v1/indicators/{self._TYPES[ioc.type]}/{value}/general",
            headers=headers,
        )

    def parse(self, payload: dict[str, Any]) -> Verdict:
        info = payload.get("pulse_info", {})
        count = int(info.get("count", 0))
        tags: list[str] = []
        for pulse in info.get("pulses", []):
            for tag in pulse.get("tags", []):
                if tag not in tags:
                    tags.append(tag)
        return Verdict(
            source=self.name,
            weight=self.weight,
            malicious=_clamp(count / self.saturation),
            details={"pulse_count": count, "tags": tags[:10]},
        )


# ── Transports ──────────────────────────────────────────────────────────────


class RateLimiter:
    """Keeps at least ``interval`` seconds between calls to the same source."""

    def __init__(self, per_minute: dict[str, float], clock=time.monotonic, sleep=time.sleep):
        self.intervals = {name: 60.0 / rpm for name, rpm in per_minute.items() if rpm > 0}
        self._last: dict[str, float] = {}
        self._clock = clock
        self._sleep = sleep

    def wait(self, source: str) -> None:
        interval = self.intervals.get(source)
        if interval is None:
            return
        last = self._last.get(source)
        if last is not None:
            remaining = interval - (self._clock() - last)
            if remaining > 0:
                self._sleep(remaining)
        self._last[source] = self._clock()


def http_transport(limiter: RateLimiter | None = None, timeout: float = 15.0) -> Transport:
    def fetch(source: str, ioc: IOC, request: Request) -> dict[str, Any] | None:
        if limiter:
            limiter.wait(source)
        req = urllib.request.Request(
            request.url, headers={"User-Agent": USER_AGENT, **request.headers}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code in (401, 403):
                raise SourceError(f"{source}: API key rejected (HTTP {exc.code})") from exc
            if exc.code == 429:
                raise SourceError(f"{source}: rate limit or daily quota exceeded") from exc
            raise SourceError(f"{source}: HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise SourceError(f"{source}: {exc}") from exc

    return fetch


def fixture_transport(fixture: dict[str, dict[str, Any]]) -> Transport:
    """Replay recorded responses: ``fixture[source][indicator] -> payload``."""

    def fetch(source: str, ioc: IOC, request: Request) -> dict[str, Any] | None:
        return fixture.get(source, {}).get(ioc.value)

    return fetch


class CachingTransport:
    """Caches answers on disk so repeated runs do not burn API quota."""

    def __init__(self, inner: Transport, path, ttl_seconds: float, clock=time.time):
        self.inner = inner
        self.path = path
        self.ttl = ttl_seconds
        self.clock = clock
        try:
            self.entries: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self.entries = {}

    def __call__(self, source: str, ioc: IOC, request: Request) -> dict[str, Any] | None:
        key = f"{source}:{ioc.type.value}:{ioc.value}"
        hit = self.entries.get(key)
        if hit and self.clock() - hit["at"] < self.ttl:
            return hit["payload"]
        payload = self.inner(source, ioc, request)
        self.entries[key] = {"at": self.clock(), "payload": payload}
        return payload

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.entries), encoding="utf-8")
