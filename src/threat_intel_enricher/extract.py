"""Pull IOCs out of the places they actually arrive: alert text, reports, emails, PDFs.

A plain list (one IOC per line) is just a special case of free text, so there
is one code path. Two kinds of false positive are handled explicitly:

* File names that look like domains. ``invoice.pdf`` is rejected by the Public
  Suffix List. ``setup.zip``, ``clip.mov`` and ``script.py`` are harder,
  because .zip, .mov and .py are real top-level domains. Such names are only
  kept when the author marked them as IOCs: defanged (``setup[.]zip``) or alone
  on a line. ``keep_ambiguous=True`` keeps them all.
* Numbers that look like hashes. A 32-character run of only digits is far more
  likely an ID than an MD5, so all-digit "hashes" are dropped.
"""

from __future__ import annotations

import email
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from html.parser import HTMLParser
from pathlib import Path

from threat_intel_enricher.ioc import IOC, IOCType, classify, is_defanged, public_suffix, refang

# TLDs that collide with common file extensions.
AMBIGUOUS_TLDS = frozenset({"zip", "mov", "py", "sh", "pl", "rs", "md", "so", "pm", "ps"})

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.IGNORECASE)
_URL_TRAIL = ".,;:!?)]}'\""
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE)
_HASH = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])",
                   re.IGNORECASE)
_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?![\w-])",
    re.IGNORECASE)
_TOKEN = re.compile(r"\S+")


@dataclass
class Extraction:
    iocs: list[IOC] = field(default_factory=list)
    dropped_ambiguous: list[str] = field(default_factory=list)


def _explicit_values(text: str) -> set[str]:
    """Values the author clearly meant as IOCs: defanged tokens, or a line holding one token."""
    explicit = set()
    for token in _TOKEN.findall(text):
        if is_defanged(token):
            explicit.add(classify(token).value)
    for line in text.splitlines():
        line = line.strip()
        if line and len(line.split()) == 1:
            explicit.add(classify(line).value)
    return explicit


def extract_text(text: str, *, keep_ambiguous: bool = False,
                 explicit: set[str] | None = None) -> Extraction:
    explicit = (explicit or set()) | _explicit_values(text)
    clean = refang(text)
    found: list[tuple[int, IOC]] = []
    dropped: list[str] = []

    # URLs first, then blank them out so their hosts and paths aren't re-extracted.
    masked = list(clean)
    for m in _URL.finditer(clean):
        url = m.group(0).rstrip(_URL_TRAIL)
        found.append((m.start(), classify(url)))
        masked[m.start():m.start() + len(url)] = " " * len(url)
    rest = "".join(masked)

    for m in _HASH.finditer(rest):
        if not m.group(0).isdigit():
            found.append((m.start(), classify(m.group(0))))
    for pattern in (_IPV4, _IPV6):
        for m in pattern.finditer(rest):
            ioc = classify(m.group(0))
            if ioc.type in (IOCType.IPV4, IOCType.IPV6):
                found.append((m.start(), ioc))
    for m in _DOMAIN.finditer(rest):
        ioc = classify(m.group(0))
        if ioc.type != IOCType.DOMAIN:
            continue
        if (public_suffix(ioc.value) in AMBIGUOUS_TLDS and not keep_ambiguous
                and ioc.value not in explicit):
            dropped.append(ioc.value)
            continue
        found.append((m.start(), ioc))

    result = Extraction(dropped_ambiguous=sorted(set(dropped)))
    seen: set[tuple[IOCType, str]] = set()
    for _, ioc in sorted(found, key=lambda pair: pair[0]):
        if (ioc.type, ioc.value) not in seen:
            seen.add((ioc.type, ioc.value))
            result.iocs.append(ioc)
    return result


class _HTMLText(HTMLParser):
    """Visible text plus every href/src, because phishing links hide in attributes."""

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name in ("href", "src", "action") and value:
                self.parts.append(f"\n{value}\n")

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def html_to_text(html: str) -> str:
    parser = _HTMLText()
    parser.feed(html)
    return " ".join(parser.parts)


EMAIL_HEADERS = ("From", "Reply-To", "Return-Path", "Sender", "Received", "X-Originating-IP",
                 "X-Sender-IP")


def email_text(raw: bytes) -> tuple[str, set[str]]:
    """Headers that carry infrastructure, body text and links, and attachment hashes.

    Attachment hashes are returned as explicit IOCs: they are exactly what
    you'd look up in VirusTotal.
    """
    msg = email.message_from_bytes(raw, policy=policy.default)
    assert isinstance(msg, EmailMessage)
    chunks = []
    for name in EMAIL_HEADERS:
        for value in msg.get_all(name) or []:
            chunks.append(str(value))
    explicit: set[str] = set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            continue
        if part.get_filename():
            for algo in ("md5", "sha1", "sha256"):
                digest = hashlib.new(algo, payload).hexdigest()
                chunks.append(digest)
                explicit.add(digest)
            continue
        charset = part.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace")
        chunks.append(html_to_text(text) if part.get_content_type() == "text/html" else text)
    return "\n".join(chunks), explicit


def pdf_text(path: Path) -> str:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise RuntimeError("reading PDFs needs pypdf: pip install 'threat-intel-enricher[pdf]'"
                           ) from exc
    return "\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)


def extract_file(path: Path, *, keep_ambiguous: bool = False) -> Extraction:
    suffix = path.suffix.lower()
    if suffix == ".eml":
        text, explicit = email_text(path.read_bytes())
        return extract_text(text, keep_ambiguous=keep_ambiguous, explicit=explicit)
    if suffix == ".pdf":
        return extract_text(pdf_text(path), keep_ambiguous=keep_ambiguous)
    text = path.read_text(errors="replace")
    if suffix in (".html", ".htm"):
        text = html_to_text(text)
    return extract_text(text, keep_ambiguous=keep_ambiguous)
