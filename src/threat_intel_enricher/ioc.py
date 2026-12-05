"""IOC model and classification."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum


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
_TLD = re.compile(r"^[a-z][a-z0-9-]{1,62}$")


@dataclass(frozen=True)
class IOC:
    value: str
    type: IOCType
    routable: bool = True
    note: str = ""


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


def is_domain(value: str) -> bool:
    if len(value) > 253 or "." not in value:
        return False
    labels = value.split(".")
    return all(_LABEL.match(label) for label in labels) and bool(_TLD.match(labels[-1]))


def classify(raw: str) -> IOC:
    value = raw.strip()

    if _URL.match(value):
        return IOC(value, IOCType.URL)

    if len(value) in _HASH_BY_LEN and _HEX.match(value):
        return IOC(value.lower(), _HASH_BY_LEN[len(value)])

    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        ioc_type = IOCType.IPV4 if addr.version == 4 else IOCType.IPV6
        if not addr.is_global:
            return IOC(str(addr), ioc_type, routable=False, note=_ip_note(addr))
        return IOC(str(addr), ioc_type)

    domain = value.lower().rstrip(".")
    if is_domain(domain):
        return IOC(domain, IOCType.DOMAIN)

    return IOC(value, IOCType.UNKNOWN, routable=False, note="could not classify")
