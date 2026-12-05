import pytest
import requests
import responses
from conftest import load

from threat_intel_enricher.ioc import IOC, IOCType
from threat_intel_enricher.sources import (
    OTX,
    AbuseIPDB,
    AuthError,
    QuotaError,
    SourceError,
    VirusTotal,
    sources_from_env,
)
from threat_intel_enricher.sources.base import RateLimiter
from threat_intel_enricher.sources.virustotal import url_id

IP = IOC("198.51.100.7", IOCType.IPV4)
SHA256 = IOC("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", IOCType.SHA256)
DOMAIN = IOC("example-c2.top", IOCType.DOMAIN)


def make(cls, sleep):
    return cls("test-key", interval=0, sleep=sleep)


@responses.activate
def test_abuseipdb_normalises_fields_and_sends_key(no_sleep):
    responses.get("https://api.abuseipdb.com/api/v2/check", json=load("abuseipdb_check.json"))
    result = make(AbuseIPDB, no_sleep[0]).lookup(IP)
    assert result.found
    assert result.data["abuse_confidence"] == 100
    assert result.data["total_reports"] == 1520
    assert result.data["is_tor"] is True
    req = responses.calls[0].request
    assert req.headers["Key"] == "test-key"
    assert "ipAddress=198.51.100.7" in req.url


@responses.activate
def test_abuseipdb_zero_reports_is_not_a_record(no_sleep):
    body = load("abuseipdb_clean.json")
    body["data"]["isWhitelisted"] = False
    responses.get("https://api.abuseipdb.com/api/v2/check", json=body)
    assert not make(AbuseIPDB, no_sleep[0]).lookup(IOC("8.8.8.8", IOCType.IPV4)).found


@responses.activate
def test_abuseipdb_allowlisted_counts_as_a_record(no_sleep):
    responses.get("https://api.abuseipdb.com/api/v2/check", json=load("abuseipdb_clean.json"))
    result = make(AbuseIPDB, no_sleep[0]).lookup(IOC("8.8.8.8", IOCType.IPV4))
    assert result.found and result.data["is_whitelisted"]


def test_abuseipdb_does_not_support_domains():
    assert not AbuseIPDB("k").supports(DOMAIN)


@responses.activate
def test_virustotal_file(no_sleep):
    responses.get(f"https://www.virustotal.com/api/v3/files/{SHA256.value}",
                  json=load("virustotal_file.json"))
    result = make(VirusTotal, no_sleep[0]).lookup(SHA256)
    assert result.found
    assert result.data["malicious"] == 62
    assert result.data["threat_label"] == "eicar/test"
    assert responses.calls[0].request.headers["x-apikey"] == "test-key"


@responses.activate
def test_virustotal_404_is_not_found_not_an_error(no_sleep):
    responses.get("https://www.virustotal.com/api/v3/domains/example-c2.top",
                  json=load("virustotal_not_found.json"), status=404)
    assert make(VirusTotal, no_sleep[0]).lookup(DOMAIN).found is False


def test_virustotal_url_id_is_unpadded_urlsafe_base64():
    assert url_id("http://example.com/") == "aHR0cDovL2V4YW1wbGUuY29tLw"


@responses.activate
def test_otx_tags_and_allowlist(no_sleep):
    responses.get("https://otx.alienvault.com/api/v1/indicators/domain/example-c2.top/general",
                  json=load("otx_general.json"))
    result = make(OTX, no_sleep[0]).lookup(DOMAIN)
    assert result.data["pulse_count"] == 4
    assert result.data["tags"][0] == "c2"  # case-folded and counted
    assert result.data["allowlisted"] is False

    responses.get("https://otx.alienvault.com/api/v1/indicators/domain/google.com/general",
                  json=load("otx_allowlisted.json"))
    result = make(OTX, no_sleep[0]).lookup(IOC("google.com", IOCType.DOMAIN))
    assert result.data["allowlisted"] and "whitelist" in result.data["validation"]


@responses.activate
def test_auth_error_disables_source(no_sleep):
    responses.get("https://api.abuseipdb.com/api/v2/check", status=401)
    source = make(AbuseIPDB, no_sleep[0])
    with pytest.raises(AuthError):
        source.lookup(IP)
    with pytest.raises(SourceError, match="disabled"):
        source.lookup(IP)
    assert len(responses.calls) == 1  # second lookup never hit the network


@responses.activate
def test_retries_server_errors_then_succeeds(no_sleep):
    url = "https://api.abuseipdb.com/api/v2/check"
    responses.get(url, status=503)
    responses.get(url, json=load("abuseipdb_check.json"))
    assert make(AbuseIPDB, no_sleep[0]).lookup(IP).found
    assert len(responses.calls) == 2


@responses.activate
def test_429_honours_retry_after_then_gives_up(no_sleep):
    sleep, sleeps = no_sleep
    responses.get("https://api.abuseipdb.com/api/v2/check", status=429,
                  headers={"Retry-After": "7"})
    with pytest.raises(QuotaError):
        make(AbuseIPDB, sleep).lookup(IP)
    assert 7.0 in sleeps


@responses.activate
def test_network_error_becomes_source_error(no_sleep):
    responses.get("https://api.abuseipdb.com/api/v2/check",
                  body=requests.ConnectionError("boom"))
    with pytest.raises(SourceError, match="network error"):
        make(AbuseIPDB, no_sleep[0]).lookup(IP)


def test_rate_limiter_spaces_calls():
    now = [0.0]
    sleeps: list[float] = []
    limiter = RateLimiter(15.0, clock=lambda: now[0], sleep=sleeps.append)
    limiter.wait()
    limiter.wait()
    limiter.wait()
    assert sleeps == [15.0, 30.0]


def test_sources_from_env_skips_missing_keys():
    sources, missing = sources_from_env(env={"VT_API_KEY": "x"})
    assert [s.name for s in sources] == ["virustotal"]
    assert missing == ["abuseipdb", "otx"]
    with pytest.raises(ValueError):
        sources_from_env(["shodan"], env={})
