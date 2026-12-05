"""AlienVault OTX indicator ``general`` section. IPs, domains, hostnames, URLs, hashes.

Docs: https://otx.alienvault.com/api

Normalised ``data`` keys:
    pulse_count     number of OTX pulses (community reports) that contain the indicator
    pulse_names     up to five pulse names
    tags            up to ten most common tags across those pulses
    allowlisted     OTX's ``validation`` list says the indicator is known-good
    validation      the validation sources, e.g. ["whitelist", "majestic"]
"""

from __future__ import annotations

from collections import Counter
from urllib.parse import quote

from threat_intel_enricher.ioc import HASH_TYPES, IOC, IOCType, registered_domain
from threat_intel_enricher.sources.base import Source, SourceError, SourceResult

API_ROOT = "https://otx.alienvault.com/api/v1/indicators"


def section(ioc: IOC) -> str:
    if ioc.type == IOCType.IPV4:
        return "IPv4"
    if ioc.type == IOCType.IPV6:
        return "IPv6"
    if ioc.type == IOCType.DOMAIN:
        # OTX separates registrable domains from hostnames under them.
        return "domain" if registered_domain(ioc.value) == ioc.value else "hostname"
    if ioc.type == IOCType.URL:
        return "url"
    if ioc.type in HASH_TYPES:
        return "file"
    raise ValueError(f"unsupported IOC type {ioc.type}")


class OTX(Source):
    name = "otx"
    supported = frozenset({IOCType.IPV4, IOCType.IPV6, IOCType.DOMAIN, IOCType.URL}) | HASH_TYPES
    default_interval = 0.5

    def _lookup(self, ioc: IOC) -> SourceResult:
        url = f"{API_ROOT}/{section(ioc)}/{quote(ioc.value, safe='')}/general"
        resp = self._get(url, headers={"X-OTX-API-KEY": self.api_key})
        if resp is None:
            return SourceResult(self.name, found=False)
        try:
            body = resp.json()
            pulse_info = body.get("pulse_info") or {}
        except (ValueError, AttributeError) as exc:
            raise SourceError(f"{self.name}: unexpected response shape") from exc

        pulses = pulse_info.get("pulses") or []
        tags = Counter(t.lower() for p in pulses for t in (p.get("tags") or []))
        validation = [v.get("source", "") for v in (body.get("validation") or [])]
        data = {
            "pulse_count": int(pulse_info.get("count") or len(pulses)),
            "pulse_names": [p.get("name", "") for p in pulses[:5]],
            "tags": [t for t, _ in tags.most_common(10)],
            "allowlisted": bool(validation),
            "validation": validation,
        }
        return SourceResult(self.name, found=data["pulse_count"] > 0 or data["allowlisted"],
                            data=data)
