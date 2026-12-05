"""MISP expansion and hover module for threat-intel-enricher.

Install into the Python environment misp-modules runs in:

    pip install threat-intel-enricher
    cp threat_intel_enricher.py <misp-modules>/misp_modules/modules/expansion/

then restart misp-modules and enable "threat_intel_enricher" under
Administration > Server Settings > Plugin settings > Enrichment, filling in
whichever API keys you have. A source without a key is skipped.

The module answers with a text attribute: the score, the severity, what each
source said and why the score is what it is. Private, reserved and other
non-routable values are answered locally and never sent to any API.
"""

import json

from threat_intel_enricher.enricher import Enricher
from threat_intel_enricher.ioc import IOCType, classify
from threat_intel_enricher.report import label, source_details
from threat_intel_enricher.sources import SOURCE_CLASSES

misperrors = {"error": "Error"}

mispattributes = {
    "input": ["ip-src", "ip-dst", "domain", "hostname", "url", "md5", "sha1", "sha256"],
    "output": ["text"],
}

moduleinfo = {
    "version": "0.2",
    "author": "Enea Shehu",
    "description": "Risk-score an attribute with AbuseIPDB, VirusTotal and AlienVault OTX.",
    "module-type": ["expansion", "hover"],
    "name": "Threat Intel Enricher",
    "requirements": ["threat-intel-enricher", "API key for at least one of the sources"],
    "features": "Explained 0-100 risk score combining every source that knows the attribute.",
    "references": ["https://github.com/enoshehu/Threat_Intel_Enricher"],
    "input": "ip-src, ip-dst, domain, hostname, url, md5, sha1, sha256",
    "output": "text",
}

moduleconfig = ["abuseipdb_api_key", "virustotal_api_key", "otx_api_key"]

_CONFIG_KEY = {"abuseipdb": "abuseipdb_api_key", "virustotal": "virustotal_api_key",
               "otx": "otx_api_key"}


def _attribute_value(request):
    """Accept both the current {'attribute': {...}} format and the legacy {'<type>': value}."""
    attribute = request.get("attribute")
    if isinstance(attribute, dict) and attribute.get("value"):
        return attribute["value"]
    for attr_type in mispattributes["input"]:
        if request.get(attr_type):
            return request[attr_type]
    return None


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    value = _attribute_value(request)
    if not value:
        misperrors["error"] = "Unsupported attribute type"
        return misperrors

    config = request.get("config") or {}
    sources = [cls(config[_CONFIG_KEY[name]]) for name, cls in SOURCE_CLASSES.items()
               if config.get(_CONFIG_KEY[name])]
    if not sources:
        misperrors["error"] = "No API key configured for any source"
        return misperrors

    ioc = classify(value)
    if ioc.type == IOCType.UNKNOWN or not ioc.routable:
        text = f"Not looked up: {ioc.note or 'could not classify'}"
        return {"results": [{"types": ["text"], "values": [text]}]}

    result = Enricher(sources, workers=len(sources)).enrich([ioc])[0]
    lines = [f"{label(result)} {result.score}/100 ({ioc.type.value} {ioc.value})"]
    lines += source_details(result)
    lines += [f"why: {line}" for line in result.explanation]
    lines += [f"error ({name}): {err}" for name, err in result.errors.items()]
    return {"results": [{"types": ["text"], "values": ["\n".join(lines)]}]}


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
