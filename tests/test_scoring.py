import pytest

from threat_intel_enricher.ioc import IOCType
from threat_intel_enricher.scoring import ScoringConfig, score, severity_for
from threat_intel_enricher.sources.base import SourceResult


def vt(mal, susp=0, harmless=10, undetected=10):
    return SourceResult("virustotal", True, {"malicious": mal, "suspicious": susp,
                                             "harmless": harmless, "undetected": undetected})


def otx(pulses, allowlisted=False):
    return SourceResult("otx", pulses > 0 or allowlisted, {
        "pulse_count": pulses, "allowlisted": allowlisted,
        "validation": ["whitelist"] if allowlisted else []})


def abuse(conf, reports=10, whitelisted=False):
    return SourceResult("abuseipdb", reports > 0 or whitelisted, {
        "abuse_confidence": conf, "total_reports": reports, "distinct_reporters": reports,
        "is_whitelisted": whitelisted})


def test_known_bad_hash_is_no_longer_rated_low():
    """Regression: the old scorer counted AbuseIPDB (IP-only) as 0 for hashes, capping them at 60.

    A hash flagged by 45 of 60 engines and in 8 OTX pulses came out 48/100 LOW.
    """
    result = score([vt(45, 5, 10, 0), otx(8)], IOCType.MD5)
    assert result.severity == "CRITICAL", result.explanation


@pytest.mark.parametrize("strategy", ["noisy_or", "weighted_mean"])
def test_source_without_record_does_not_dilute(strategy):
    cfg = ScoringConfig(strategy=strategy)
    alone = score([abuse(100)], IOCType.IPV4, cfg)
    with_empty = score([abuse(100), SourceResult("otx", False, {})], IOCType.IPV4, cfg)
    assert alone.score == with_empty.score
    assert "otx: no record (not counted)" in with_empty.explanation


def test_no_records_means_no_score():
    assert score([SourceResult("virustotal", False)], IOCType.DOMAIN) is None


def test_noisy_or_agreement_raises_score_mean_does_not():
    one = [abuse(80)]
    two = [abuse(80), vt(4)]
    assert score(two, IOCType.IPV4).score > score(one, IOCType.IPV4).score
    mean = ScoringConfig(strategy="weighted_mean")
    assert score(two, IOCType.IPV4, mean).score == score(one, IOCType.IPV4, mean).score


def test_single_vt_engine_on_an_ip_is_low_noise():
    assert score([vt(1, harmless=60, undetected=20)], IOCType.IPV4).severity == "CLEAN"


def test_allowlist_caps_but_does_not_zero():
    result = score([vt(10), otx(50, allowlisted=True)], IOCType.DOMAIN)
    assert result.score == 50
    assert any("capped" in line for line in result.explanation)


def test_explanation_names_every_contribution():
    result = score([abuse(90, reports=12), vt(3)], IOCType.IPV4)
    text = "\n".join(result.explanation)
    assert "AbuseIPDB confidence 90/100" in text
    assert "VirusTotal 3 malicious" in text
    assert result.evidence == ["abuseipdb", "virustotal"]


def test_bad_strategy_rejected():
    with pytest.raises(ValueError):
        ScoringConfig(strategy="max")


@pytest.mark.parametrize("value,band", [(0, "CLEAN"), (20, "CLEAN"), (21, "LOW"), (50, "LOW"),
                                        (51, "MEDIUM"), (76, "HIGH"), (91, "CRITICAL")])
def test_bands(value, band):
    assert severity_for(value) == band


def test_critical_needs_two_sources():
    assert score([vt(60)], IOCType.SHA256).severity == "HIGH"
    assert score([abuse(100)], IOCType.IPV4).severity == "HIGH"
    assert score([abuse(100), vt(5)], IOCType.IPV4).severity == "CRITICAL"
