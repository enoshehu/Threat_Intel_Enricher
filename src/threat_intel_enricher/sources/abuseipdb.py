"""AbuseIPDB v2 ``check`` endpoint. IP addresses only.

Docs: https://docs.abuseipdb.com/#check-endpoint
Free tier: 1,000 checks per day.

Normalised ``data`` keys:
    abuse_confidence    0-100, AbuseIPDB's own confidence that the IP is abusive
    total_reports       reports in the lookback window
    distinct_reporters  distinct users who reported it
    is_whitelisted      AbuseIPDB marks some well-known infrastructure as allowlisted
    is_tor, usage_type, country, isp, last_reported_at
"""

from __future__ import annotations

from threat_intel_enricher.ioc import IOC, IP_TYPES
from threat_intel_enricher.sources.base import Source, SourceError, SourceResult

API_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDB(Source):
    name = "abuseipdb"
    supported = IP_TYPES
    default_interval = 1.0
    max_age_days = 90

    def _lookup(self, ioc: IOC) -> SourceResult:
        resp = self._get(
            API_URL,
            headers={"Key": self.api_key, "Accept": "application/json"},
            params={"ipAddress": ioc.value, "maxAgeInDays": self.max_age_days},
        )
        if resp is None:
            return SourceResult(self.name, found=False)
        try:
            d = resp.json()["data"]
        except (ValueError, KeyError) as exc:
            raise SourceError(f"{self.name}: unexpected response shape") from exc

        data = {
            "abuse_confidence": int(d.get("abuseConfidenceScore") or 0),
            "total_reports": int(d.get("totalReports") or 0),
            "distinct_reporters": int(d.get("numDistinctUsers") or 0),
            "is_whitelisted": bool(d.get("isWhitelisted")),
            "is_tor": bool(d.get("isTor")),
            "usage_type": d.get("usageType"),
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "last_reported_at": d.get("lastReportedAt"),
        }
        # AbuseIPDB answers for every public IP. Zero reports is "no record", not "benign".
        found = data["total_reports"] > 0 or data["is_whitelisted"]
        return SourceResult(self.name, found=found, data=data)
