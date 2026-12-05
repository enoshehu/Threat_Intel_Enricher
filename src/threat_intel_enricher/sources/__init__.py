"""Threat-intel sources and how to build them from environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping

from threat_intel_enricher.sources.abuseipdb import AbuseIPDB
from threat_intel_enricher.sources.base import (
    AuthError,
    QuotaError,
    Source,
    SourceError,
    SourceResult,
)
from threat_intel_enricher.sources.otx import OTX
from threat_intel_enricher.sources.virustotal import VirusTotal

SOURCE_CLASSES: dict[str, type[Source]] = {
    "abuseipdb": AbuseIPDB,
    "virustotal": VirusTotal,
    "otx": OTX,
}

KEY_ENV_VARS = {
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "virustotal": "VT_API_KEY",
    "otx": "OTX_API_KEY",
}

__all__ = [
    "KEY_ENV_VARS",
    "OTX",
    "SOURCE_CLASSES",
    "AbuseIPDB",
    "AuthError",
    "QuotaError",
    "Source",
    "SourceError",
    "SourceResult",
    "VirusTotal",
    "sources_from_env",
]


def sources_from_env(names: list[str] | None = None,
                     env: Mapping[str, str] | None = None) -> tuple[list[Source], list[str]]:
    """Build every requested source whose API key is set.

    Returns the sources and the names of those skipped for lack of a key.
    """
    env = os.environ if env is None else env
    sources: list[Source] = []
    missing: list[str] = []
    for name in names or list(SOURCE_CLASSES):
        if name not in SOURCE_CLASSES:
            raise ValueError(f"unknown source {name!r}; choose from {', '.join(SOURCE_CLASSES)}")
        key = env.get(KEY_ENV_VARS[name], "").strip()
        if not key:
            missing.append(name)
            continue
        sources.append(SOURCE_CLASSES[name](key))
    return sources, missing
