import pytest

from threat_intel_enricher.ioc import IOCType, classify, refang, registered_domain


@pytest.mark.parametrize("raw,expected", [
    ("hxxp://evil[.]com/a", "http://evil.com/a"),
    ("hXXps[:]//evil[.]com", "https://evil.com"),
    ("evil(.)com", "evil.com"),
    ("evil{.}com", "evil.com"),
    ("evil[dot]com", "evil.com"),
    ("1.2.3[.]4", "1.2.3.4"),
    ("http[://]evil.com", "http://evil.com"),
    ("fxp://files[.]evil.com", "ftp://files.evil.com"),
])
def test_refang(raw, expected):
    assert refang(raw) == expected


@pytest.mark.parametrize("raw,ioc_type,value", [
    ("8.8.8.8", IOCType.IPV4, "8.8.8.8"),
    ("2606:4700:4700::1111", IOCType.IPV6, "2606:4700:4700::1111"),
    ("Mail.Evil-C2.co.uk.", IOCType.DOMAIN, "mail.evil-c2.co.uk"),
    ("evil[.]com", IOCType.DOMAIN, "evil.com"),
    ("bücher.de", IOCType.DOMAIN, "xn--bcher-kva.de"),
    ("44D88612FEA8A8F36DE82E1278ABB02F", IOCType.MD5, "44d88612fea8a8f36de82e1278abb02f"),
    ("hxxp://EVIL.com:8080/Path?Q=1", IOCType.URL, "http://evil.com:8080/Path?Q=1"),
    ("http://[2606:4700::1111]/x", IOCType.URL, "http://[2606:4700::1111]/x"),
])
def test_classify(raw, ioc_type, value):
    ioc = classify(raw)
    assert (ioc.type, ioc.value, ioc.routable) == (ioc_type, value, True)


@pytest.mark.parametrize("raw", ["999.999.999.999", "256.1.1.1", "invoice.pdf", "server.local",
                                 "not a thing", "-bad-.com", "http://under_score/"])
def test_rejects(raw):
    assert classify(raw).type == IOCType.UNKNOWN


@pytest.mark.parametrize("raw", ["10.0.0.1", "192.168.1.50", "127.0.0.1", "169.254.1.1",
                                 "203.0.113.66", "198.51.100.10", "100.64.0.1", "224.0.0.1",
                                 "2001:db8::1", "fe80::1", "http://192.168.1.1/admin"])
def test_non_routable_never_leaves_the_machine(raw):
    ioc = classify(raw)
    assert not ioc.routable and ioc.note


def test_registered_domain_uses_public_suffix_list():
    assert registered_domain("a.b.evil.co.uk") == "evil.co.uk"
    assert registered_domain("foo.blogspot.com") == "blogspot.com"  # ICANN section only
    assert registered_domain("report.pdf") == ""
