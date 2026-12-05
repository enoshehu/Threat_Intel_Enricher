"""IOC model, refanging and classification.

Indicators arrive defanged (``hxxp://evil[.]com``) in reports, tickets and
feeds, so everything is refanged before it is classified. IP addresses are
checked with the standard ``ipaddress`` module, and domains against the Public
Suffix List (bundled snapshot, no network access), so ``invoice.pdf`` is not
mistaken for a domain and ``evil.co.uk`` is understood as a registrable domain.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlsplit, urlunsplit

import tldextract


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"


HASH_TYPES = frozenset({IOCType.MD5, IOCType.SHA1, IOCType.SHA256})
IP_TYPES = frozenset({IOCType.IPV4, IOCType.IPV6})

_HASH_BY_LEN = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_URL = re.compile(r"^(?:https?|ftp)://\S+$", re.IGNORECASE)
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Bundled Public Suffix List snapshot; never fetched at runtime.
_PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Defang notations seen in threat reports, tickets and feeds.
_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(h[xX]{2}p|hxxxp)(s?)(?=\[?:)", re.IGNORECASE), r"http\2"),
    (re.compile(r"\bfxp(?=s?\[?:)", re.IGNORECASE), "ftp"),
    (re.compile(r"\[\s*:\s*//\s*\]|\[://\]|\(://\)"), "://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}",
                re.IGNORECASE), "."),
    (re.compile(r"\s\[dot\]\s|\s\(dot\)\s", re.IGNORECASE), "."),
    (re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.IGNORECASE), "@"),
]
_DEFANG_MARKER = re.compile(
    r"\[\s*(?:\.|dot|:|://|/|@|at)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}|\bhxxps?\b",
    re.IGNORECASE)


@dataclass(frozen=True)
class IOC:
    value: str
    type: IOCType
    routable: bool = True
    note: str = ""


def refang(text: str) -> str:
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


def is_defanged(text: str) -> bool:
    return bool(_DEFANG_MARKER.search(text))


def registered_domain(host: str) -> str:
    """``mail.evil.co.uk`` -> ``evil.co.uk``. Empty string if there is no public suffix."""
    ex = _PSL(host)
    return f"{ex.domain}.{ex.suffix}" if ex.domain and ex.suffix else ""


def public_suffix(host: str) -> str:
    return _PSL(host).suffix


def is_domain(value: str) -> bool:
    if len(value) > 253 or "." not in value:
        return False
    if not all(_LABEL.match(label) for label in value.split(".")):
        return False
    return bool(registered_domain(value))


def _ip_note(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if addr.is_loopback:
        return "loopback address"
    if addr.is_link_local:
        return "link-local address"
    if addr.is_multicast:
        return "multicast address"
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_private:
        return "private, reserved or documentation range"
    return "not globally routable"


def is_routable(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # ipaddress counts multicast as global; it is never a meaningful IOC to look up.
    return addr.is_global and not addr.is_multicast


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def _normalise_domain(value: str) -> str | None:
    value = value.lower().rstrip(".")
    try:
        value = value.encode("idna").decode("ascii")  # internationalised -> punycode
    except UnicodeError:
        return None
    return value if is_domain(value) else None


def _classify_url(value: str) -> IOC:
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return IOC(value, IOCType.UNKNOWN, routable=False, note="malformed URL")
    addr = _parse_ip(host)
    if addr is None:
        domain = _normalise_domain(host)
        if domain is None:
            return IOC(value, IOCType.UNKNOWN, routable=False, note="URL host is not a domain")
        host = domain
    netloc = f"[{host}]" if addr and addr.version == 6 else host
    if port is not None:
        netloc += f":{port}"
    if parts.username:
        netloc = f"{parts.username}@{netloc}"
    normalised = urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query,
                             parts.fragment))
    if addr is not None and not is_routable(addr):
        return IOC(normalised, IOCType.URL, routable=False, note=f"host is a {_ip_note(addr)}")
    return IOC(normalised, IOCType.URL)


def classify(raw: str) -> IOC:
    """Classify one candidate IOC. Defanged input is refanged first."""
    value = refang(raw.strip()).strip(" \t\"'`<>,;")

    if _URL.match(value):
        return _classify_url(value)

    if len(value) in _HASH_BY_LEN and _HEX.match(value):
        return IOC(value.lower(), _HASH_BY_LEN[len(value)])

    addr = _parse_ip(value)
    if addr is not None:
        ioc_type = IOCType.IPV4 if addr.version == 4 else IOCType.IPV6
        if not is_routable(addr):
            return IOC(str(addr), ioc_type, routable=False, note=_ip_note(addr))
        return IOC(str(addr), ioc_type)

    domain = _normalise_domain(value)
    if domain:
        return IOC(domain, IOCType.DOMAIN)

    if "." in value and not public_suffix(value.lower().rstrip(".")):
        return IOC(value, IOCType.UNKNOWN, routable=False,
                   note="no public suffix (internal name or file name?)")
    return IOC(value, IOCType.UNKNOWN, routable=False, note="could not classify")
