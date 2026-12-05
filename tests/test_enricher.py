from threat_intel_enricher.cache import Cache
from threat_intel_enricher.enricher import Enricher
from threat_intel_enricher.ioc import IOC, IOCType, classify
from threat_intel_enricher.sources.base import AuthError, Source, SourceResult


class FakeSource(Source):
    """Answers from a dict; counts calls."""

    name = "virustotal"
    supported = frozenset(IOCType) - {IOCType.UNKNOWN}

    def __init__(self, answers, fail=None):
        super().__init__("k", interval=0)
        self.answers = answers
        self.fail = fail or set()
        self.calls = 0

    def _lookup(self, ioc):
        self.calls += 1
        if ioc.value in self.fail:
            raise AuthError("bad key")
        data = self.answers.get(ioc.value)
        if data is None:
            return SourceResult(self.name, found=False)
        return SourceResult(self.name, found=True, data=data)


VT_BAD = {"malicious": 40, "suspicious": 0, "harmless": 10, "undetected": 20}


def test_statuses_and_sorting():
    src = FakeSource({"example-c2.top": VT_BAD})
    iocs = [classify(v) for v in ["10.0.0.1", "not an ioc", "quiet-site.com", "example-c2.top"]]
    results = Enricher([src]).enrich(iocs)
    by_value = {r.ioc.value: r for r in results}
    assert results[0].ioc.value == "example-c2.top"
    assert by_value["example-c2.top"].status == "scored"
    assert by_value["quiet-site.com"].status == "no_data"
    assert by_value["10.0.0.1"].status == "non_routable"
    assert by_value["not an ioc"].status == "unknown"
    assert src.calls == 2  # private and unknown IOCs never leave the machine


def test_errors_are_reported_not_scored():
    src = FakeSource({}, fail={"example.org"})
    [result] = Enricher([src]).enrich([IOC("example.org", IOCType.DOMAIN)])
    assert result.status == "error"
    assert "bad key" in result.errors["virustotal"]


def test_cache_prevents_second_lookup(tmp_path):
    cache = Cache(tmp_path / "c.sqlite3")
    src = FakeSource({"example-c2.top": VT_BAD})
    ioc = IOC("example-c2.top", IOCType.DOMAIN)
    Enricher([src], cache=cache).enrich([ioc])
    Enricher([src], cache=cache).enrich([ioc])
    assert src.calls == 1


def test_cache_expires(tmp_path):
    cache = Cache(tmp_path / "c.sqlite3", ttl=-1)
    src = FakeSource({})
    ioc = IOC("example.org", IOCType.DOMAIN)
    Enricher([src], cache=cache).enrich([ioc])
    Enricher([src], cache=cache).enrich([ioc])
    assert src.calls == 2


def test_failed_lookups_are_not_cached(tmp_path):
    cache = Cache(tmp_path / "c.sqlite3")
    ioc = IOC("example.org", IOCType.DOMAIN)
    Enricher([FakeSource({}, fail={"example.org"})], cache=cache).enrich([ioc])
    assert cache.get("virustotal", "domain", "example.org") is None


def test_ioc_no_source_supports_is_not_checked():
    class IPOnly(FakeSource):
        name = "abuseipdb"
        supported = frozenset({IOCType.IPV4})

    [result] = Enricher([IPOnly({})]).enrich([IOC("example.org", IOCType.DOMAIN)])
    assert result.status == "not_checked"
