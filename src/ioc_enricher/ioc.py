"""Parse raw indicator strings: refang them, classify them and decide whether to look them up."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlsplit


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"

    @property
    def is_ip(self) -> bool:
        return self in (IOCType.IPV4, IOCType.IPV6)

    @property
    def is_hash(self) -> bool:
        return self in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256)


@dataclass(frozen=True)
class IOC:
    raw: str
    value: str
    type: IOCType


# Analysts "defang" indicators in tickets and reports so nobody clicks them by accident.
# These rules undo the common styles: hxxp://, [.], (.), {.}, [dot], [:]
_REFANG_RULES = [
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]|\[://\]"), lambda m: m.group(0)[1:-1]),
    (re.compile(r"^hxxp", re.IGNORECASE), "http"),
    (re.compile(r"^fxp", re.IGNORECASE), "ftp"),
]

_HASH_LENGTHS = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)

# RFC 5737 / RFC 3849 documentation ranges. They are not globally routable, but they are
# the correct addresses to use in examples, so the tool still looks them up.
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def refang(text: str) -> str:
    value = text.strip().strip("\"'<>")
    for pattern, replacement in _REFANG_RULES:
        value = pattern.sub(replacement, value)
    return value


def classify(value: str) -> IOCType:
    try:
        ip = ipaddress.ip_address(value)
        return IOCType.IPV4 if ip.version == 4 else IOCType.IPV6
    except ValueError:
        pass

    if _HEX.match(value) and len(value) in _HASH_LENGTHS:
        return _HASH_LENGTHS[len(value)]

    if "://" in value:
        parts = urlsplit(value)
        if parts.scheme.lower() in ("http", "https", "ftp") and parts.hostname:
            return IOCType.URL
        return IOCType.UNKNOWN

    if _DOMAIN.match(value):
        return IOCType.DOMAIN

    return IOCType.UNKNOWN


def parse(raw: str) -> IOC | None:
    """Turn one input line into an IOC. Returns None for blank lines and comments."""
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        return None

    value = refang(stripped)
    ioc_type = classify(value)

    # Normalise so duplicates collapse: hashes and domains are case-insensitive.
    if ioc_type.is_hash or ioc_type is IOCType.DOMAIN:
        value = value.lower()
    elif ioc_type.is_ip:
        value = str(ipaddress.ip_address(value))

    return IOC(raw=stripped, value=value, type=ioc_type)


def skip_reason(ioc: IOC) -> str | None:
    """Explain why an indicator should not be sent to external services, or return None."""
    if not ioc.type.is_ip:
        return None

    ip = ipaddress.ip_address(ioc.value)
    if any(ip in net for net in DOCUMENTATION_NETWORKS):
        return None
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_private:
        return "private address (internal network)"
    if not ip.is_global:
        return "reserved, not globally routable"
    return None
