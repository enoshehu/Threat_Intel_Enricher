import json

import pytest
import stix2

from threat_intel_enricher.enricher import EnrichmentResult
from threat_intel_enricher.ioc import IOC, IOCType
from threat_intel_enricher.sources.base import SourceResult
from threat_intel_enricher.stix import bundle, pattern, to_json


def scored(value, ioc_type, score, severity):
    return EnrichmentResult(IOC(value, ioc_type), "scored", score, severity,
                            explanation=["VirusTotal 9 malicious"],
                            sources={"virustotal": SourceResult("virustotal", True)})


@pytest.mark.parametrize("ioc,expected", [
    (IOC("8.8.8.8", IOCType.IPV4), "[ipv4-addr:value = '8.8.8.8']"),
    (IOC("2606:4700::1111", IOCType.IPV6), "[ipv6-addr:value = '2606:4700::1111']"),
    (IOC("evil.com", IOCType.DOMAIN), "[domain-name:value = 'evil.com']"),
    (IOC("a" * 32, IOCType.MD5), f"[file:hashes.MD5 = '{'a' * 32}']"),
    (IOC("b" * 40, IOCType.SHA1), f"[file:hashes.'SHA-1' = '{'b' * 40}']"),
    (IOC("c" * 64, IOCType.SHA256), f"[file:hashes.'SHA-256' = '{'c' * 64}']"),
    (IOC("http://evil.com/a'b\\c", IOCType.URL), r"[url:value = 'http://evil.com/a\'b\\c']"),
])
def test_patterns(ioc, expected):
    assert pattern(ioc) == expected


def test_bundle_is_valid_stix_21_and_filters_by_severity():
    results = [
        scored("evil.com", IOCType.DOMAIN, 95, "CRITICAL"),
        scored("http://evil.com/a'b", IOCType.URL, 60, "MEDIUM"),
        scored("c" * 64, IOCType.SHA256, 80, "HIGH"),
        scored("meh.com", IOCType.DOMAIN, 30, "LOW"),
        EnrichmentResult(IOC("10.0.0.1", IOCType.IPV4, routable=False), "non_routable"),
    ]
    parsed = stix2.parse(to_json(results), allow_custom=False)
    indicators = [o for o in parsed.objects if o.type == "indicator"]
    assert len(indicators) == 3
    by_name = {i.name: i for i in indicators}
    assert by_name["domain evil.com"].indicator_types == ["malicious-activity"]
    assert by_name["domain evil.com"].confidence == 95
    assert by_name["url http://evil.com/a'b"].indicator_types == ["anomalous-activity"]
    assert all(i.created_by_ref == parsed.objects[0].id for i in indicators)

    high_only = bundle(results, min_severity="HIGH")
    assert len(high_only["objects"]) == 3  # identity + 2


def test_empty_export_is_still_valid():
    data = json.loads(to_json([]))
    stix2.parse(data)
    assert [o["type"] for o in data["objects"]] == ["identity"]
