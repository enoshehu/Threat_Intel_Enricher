"""Export scored IOCs as a STIX 2.1 bundle of Indicator objects.

STIX 2.1 is the exchange format MISP, OpenCTI, TheHive and most commercial
TIPs and SIEMs import. Only IOCs at or above a severity are exported (default
MEDIUM): exporting CLEAN indicators into a blocklist pipeline would be harmful.

Spec: https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from threat_intel_enricher.enricher import EnrichmentResult
from threat_intel_enricher.ioc import IOC, IOCType
from threat_intel_enricher.scoring import SEVERITY_ORDER

_NAMESPACE = uuid.UUID("6f3c5d0e-2b7a-4c1e-9a55-1e2f3a4b5c6d")
IDENTITY_ID = f"identity--{uuid.uuid5(_NAMESPACE, 'threat-intel-enricher')}"

_PATTERN_PATH = {
    IOCType.IPV4: "ipv4-addr:value",
    IOCType.IPV6: "ipv6-addr:value",
    IOCType.DOMAIN: "domain-name:value",
    IOCType.URL: "url:value",
    IOCType.MD5: "file:hashes.MD5",
    IOCType.SHA1: "file:hashes.'SHA-1'",
    IOCType.SHA256: "file:hashes.'SHA-256'",
}


def _timestamp(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def pattern(ioc: IOC) -> str:
    """STIX patterning expression; quotes and backslashes in the value are escaped."""
    escaped = ioc.value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{_PATTERN_PATH[ioc.type]} = '{escaped}']"


def _indicator(r: EnrichmentResult, now: str) -> dict[str, Any]:
    malicious = SEVERITY_ORDER.index(r.severity) >= SEVERITY_ORDER.index("HIGH")
    description = f"Risk {r.score}/100 ({r.severity}). " + " ".join(
        line.rstrip(".") + "." for line in r.explanation)
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid4()}",
        "created_by_ref": IDENTITY_ID,
        "created": now,
        "modified": now,
        "name": f"{r.ioc.type.value} {r.ioc.value}",
        "description": description,
        "indicator_types": ["malicious-activity" if malicious else "anomalous-activity"],
        "pattern": pattern(r.ioc),
        "pattern_type": "stix",
        "valid_from": now,
        "confidence": r.score,
        "labels": [r.severity.lower(), *sorted(r.sources)],
    }


def bundle(results: list[EnrichmentResult], min_severity: str = "MEDIUM",
           now: datetime | None = None) -> dict[str, Any]:
    stamp = _timestamp(now or datetime.now(timezone.utc))
    floor = SEVERITY_ORDER.index(min_severity)
    identity = {
        "type": "identity", "spec_version": "2.1", "id": IDENTITY_ID,
        "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
        "name": "threat-intel-enricher", "identity_class": "system",
    }
    indicators = [
        _indicator(r, stamp) for r in results
        if r.status == "scored" and r.ioc.type in _PATTERN_PATH
        and SEVERITY_ORDER.index(r.severity) >= floor
    ]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": [identity, *indicators]}


def to_json(results: list[EnrichmentResult], min_severity: str = "MEDIUM") -> str:
    return json.dumps(bundle(results, min_severity), indent=2)
