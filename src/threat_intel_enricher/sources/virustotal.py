"""VirusTotal API v3 object lookups. IPs, domains, URLs and file hashes.

Docs: https://docs.virustotal.com/reference/overview
Free tier: 4 requests per minute, 500 per day.

This client only *looks up* objects VirusTotal already has. It never submits
a URL or file: submitting would hand the indicator (and possibly the victim's
data) to every VirusTotal subscriber.

Normalised ``data`` keys:
    malicious, suspicious, harmless, undetected   engine counts from last_analysis_stats
    reputation          community reputation score (negative is bad)
    tags                VirusTotal tags
    threat_label        files only: popular_threat_classification.suggested_threat_label
    last_analysis_date  unix timestamp
"""

from __future__ import annotations

import base64
from urllib.parse import quote

from threat_intel_enricher.ioc import HASH_TYPES, IOC, IOCType
from threat_intel_enricher.sources.base import Source, SourceError, SourceResult

API_ROOT = "https://www.virustotal.com/api/v3"


def url_id(url: str) -> str:
    """VirusTotal's URL identifier: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def object_path(ioc: IOC) -> str:
    if ioc.type in (IOCType.IPV4, IOCType.IPV6):
        return f"ip_addresses/{quote(ioc.value, safe='')}"
    if ioc.type == IOCType.DOMAIN:
        return f"domains/{ioc.value}"
    if ioc.type == IOCType.URL:
        return f"urls/{url_id(ioc.value)}"
    if ioc.type in HASH_TYPES:
        return f"files/{ioc.value}"
    raise ValueError(f"unsupported IOC type {ioc.type}")


class VirusTotal(Source):
    name = "virustotal"
    supported = frozenset({IOCType.IPV4, IOCType.IPV6, IOCType.DOMAIN, IOCType.URL}) | HASH_TYPES
    default_interval = 15.0  # 4/minute on the free tier

    def _lookup(self, ioc: IOC) -> SourceResult:
        resp = self._get(f"{API_ROOT}/{object_path(ioc)}", headers={"x-apikey": self.api_key})
        if resp is None:
            return SourceResult(self.name, found=False)
        try:
            attrs = resp.json()["data"]["attributes"]
        except (ValueError, KeyError) as exc:
            raise SourceError(f"{self.name}: unexpected response shape") from exc

        stats = attrs.get("last_analysis_stats") or {}
        classification = attrs.get("popular_threat_classification") or {}
        data = {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "reputation": int(attrs.get("reputation", 0)),
            "tags": list(attrs.get("tags") or [])[:10],
            "threat_label": classification.get("suggested_threat_label"),
            "last_analysis_date": attrs.get("last_analysis_date"),
        }
        engines = data["malicious"] + data["suspicious"] + data["harmless"] + data["undetected"]
        return SourceResult(self.name, found=engines > 0, data=data)
