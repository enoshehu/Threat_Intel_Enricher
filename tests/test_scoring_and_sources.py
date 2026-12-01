import base64
import unittest

from ioc_enricher.enrich import enrich, read_indicators
from ioc_enricher.ioc import parse
from ioc_enricher.scoring import Severity, band, risk_score
from ioc_enricher.sources import (
    OTX,
    AbuseIPDB,
    RateLimiter,
    SourceError,
    Verdict,
    VirusTotal,
    fixture_transport,
)


def verdict(weight, malicious):
    return Verdict(source="x", weight=weight, malicious=malicious, details={})


class ScoringTests(unittest.TestCase):
    def test_bands(self):
        self.assertIs(band(0), Severity.CLEAN)
        self.assertIs(band(20), Severity.CLEAN)
        self.assertIs(band(21), Severity.LOW)
        self.assertIs(band(51), Severity.MEDIUM)
        self.assertIs(band(76), Severity.HIGH)
        self.assertIs(band(91), Severity.CRITICAL)

    def test_missing_sources_do_not_cap_the_score(self):
        # A file hash cannot be checked in AbuseIPDB. The old version scored a hash
        # flagged by 45 engines as LOW because the missing 40% weight counted as zero.
        score, severity = risk_score([verdict(0.4, 1.0), verdict(0.2, 0.8)])
        self.assertGreaterEqual(score, 76)
        self.assertIn(severity, (Severity.HIGH, Severity.CRITICAL))

    def test_one_strong_source_is_not_diluted_to_clean(self):
        score, severity = risk_score([verdict(0.4, 1.0), verdict(0.4, 0.0), verdict(0.2, 0.0)])
        self.assertEqual(score, 80)
        self.assertIs(severity, Severity.HIGH)

    def test_critical_needs_more_than_one_source(self):
        score, _ = risk_score([verdict(0.4, 1.0)])
        self.assertLess(score, 91)
        score, severity = risk_score([verdict(0.4, 1.0), verdict(0.4, 1.0)])
        self.assertIs(severity, Severity.CRITICAL)

    def test_all_clean(self):
        self.assertEqual(risk_score([verdict(0.4, 0.0), verdict(0.2, 0.0)]), (0, Severity.CLEAN))


class ParserTests(unittest.TestCase):
    def test_abuseipdb(self):
        v = AbuseIPDB("k").parse({"data": {"abuseConfidenceScore": 85, "totalReports": 12}})
        self.assertAlmostEqual(v.malicious, 0.85)
        self.assertEqual(v.details["total_reports"], 12)

    def test_virustotal_saturates_and_reads_label(self):
        payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 50, "suspicious": 2, "harmless": 5},
                    "popular_threat_classification": {"suggested_threat_label": "trojan.emotet"},
                }
            }
        }
        v = VirusTotal("k").parse(payload)
        self.assertEqual(v.malicious, 1.0)
        self.assertEqual(v.details["threat_label"], "trojan.emotet")

    def test_otx_deduplicates_tags(self):
        payload = {
            "pulse_info": {"count": 3, "pulses": [{"tags": ["c2", "apt"]}, {"tags": ["c2"]}]}
        }
        v = OTX().parse(payload)
        self.assertAlmostEqual(v.malicious, 0.3)
        self.assertEqual(v.details["tags"], ["c2", "apt"])

    def test_empty_payloads_are_zero_not_errors(self):
        self.assertEqual(AbuseIPDB("k").parse({}).malicious, 0)
        self.assertEqual(VirusTotal("k").parse({}).malicious, 0)
        self.assertEqual(OTX().parse({}).malicious, 0)


class RequestTests(unittest.TestCase):
    def test_virustotal_url_identifier_is_unpadded_base64(self):
        url = "http://invoice-portal.test/login.php"
        request = VirusTotal("k").request(parse(url))
        ident = request.url.rsplit("/", 1)[1]
        self.assertNotIn("=", ident)
        padded = ident + "=" * (-len(ident) % 4)
        self.assertEqual(base64.urlsafe_b64decode(padded).decode(), url)

    def test_endpoints_by_type(self):
        vt = VirusTotal("k")
        self.assertIn("/ip_addresses/203.0.113.1", vt.request(parse("203.0.113.1")).url)
        self.assertIn("/domains/a.example", vt.request(parse("a.example")).url)
        self.assertIn("/files/", vt.request(parse("d41d8cd98f00b204e9800998ecf8427e")).url)
        self.assertIn("/indicators/IPv6/", OTX().request(parse("2001:db8::1")).url)
        self.assertEqual(AbuseIPDB("secret").request(parse("8.8.8.8")).headers["Key"], "secret")

    def test_otx_key_is_optional(self):
        self.assertNotIn("X-OTX-API-KEY", OTX().request(parse("8.8.8.8")).headers)
        self.assertEqual(OTX("k").request(parse("8.8.8.8")).headers["X-OTX-API-KEY"], "k")

    def test_abuseipdb_only_handles_ips(self):
        self.assertFalse(AbuseIPDB("k").supports(parse("a.example")))


class EnrichTests(unittest.TestCase):
    sources = [AbuseIPDB("k"), VirusTotal("k"), OTX()]

    def test_private_ips_never_reach_a_transport(self):
        def transport(*_):
            raise AssertionError("must not be called")

        self.assertIs(enrich(parse("10.1.2.3"), self.sources, transport).severity, Severity.SKIPPED)

    def test_one_failing_source_does_not_lose_the_others(self):
        def transport(source, ioc, request):
            if source == "virustotal":
                raise SourceError("virustotal: rate limit or daily quota exceeded")
            if source == "abuseipdb":
                return {"data": {"abuseConfidenceScore": 100, "totalReports": 9}}
            return None

        result = enrich(parse("203.0.113.9"), self.sources, transport)
        self.assertEqual(result.score, 80)
        self.assertEqual(result.coverage, "2/3")
        self.assertEqual(len(result.errors), 1)
        self.assertFalse(result.sources["otx"]["found"])

    def test_all_sources_failing_is_an_error(self):
        def transport(*_):
            raise SourceError("down")

        self.assertIs(
            enrich(parse("203.0.113.9"), self.sources, transport).severity, Severity.ERROR
        )

    def test_unknown_indicator(self):
        result = enrich(parse("not an ioc"), self.sources, fixture_transport({}))
        self.assertIs(result.severity, Severity.INVALID)

    def test_read_indicators_deduplicates_after_refanging(self):
        iocs = read_indicators(["a[.]example", "A.EXAMPLE", "# x", "", "a.example"])
        self.assertEqual([i.value for i in iocs], ["a.example"])


class RateLimiterTests(unittest.TestCase):
    def test_waits_between_calls_to_the_same_source(self):
        now = [0.0]
        slept = []
        limiter = RateLimiter({"virustotal": 4}, clock=lambda: now[0], sleep=slept.append)
        limiter.wait("virustotal")
        now[0] = 5.0
        limiter.wait("virustotal")
        limiter.wait("otx")
        self.assertEqual(slept, [10.0])


if __name__ == "__main__":
    unittest.main()
