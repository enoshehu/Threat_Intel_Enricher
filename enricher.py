#!/usr/bin/env python3
"""
Threat Intel IOC Enricher
=========================
Takes indicators of compromise (IPs, domains, file hashes) and
queries them against free threat intelligence feeds to produce
a risk-scored report.

This is what SOC analysts do during triage: an alert fires,
you see a suspicious IP, and you need to know — is this IP
known-bad? What's its reputation? Has anyone else reported it?

Supported sources:
  - AbuseIPDB     — IP reputation database
  - VirusTotal    — Multi-engine malware/URL scanner
  - AlienVault OTX — Open Threat Exchange

Author: Enea Shehu
"""

import re
import json
import sys
from datetime import datetime
from collections import defaultdict

# ── IOC Classifier ─────────────────────────────────────────────
#
# Before you can look up an IOC, you need to know what TYPE it is.
# An IP address needs different API endpoints than a domain or hash.
#
# This is a fundamental SOC skill: IOC classification.

IOC_PATTERNS = {
    "ipv4": re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    ),
    "domain": re.compile(
        r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$"
    ),
    "md5": re.compile(
        r"^[a-fA-F0-9]{32}$"
    ),
    "sha1": re.compile(
        r"^[a-fA-F0-9]{40}$"
    ),
    "sha256": re.compile(
        r"^[a-fA-F0-9]{64}$"
    ),
    "url": re.compile(
        r"^https?://.+"
    ),
}

# Known private/reserved IP ranges — not worth looking up
PRIVATE_RANGES = [
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2[0-9]|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
    re.compile(r"^0\."),
]


def classify_ioc(value):
    """
    Determine the type of an IOC from its string format.

    Returns one of: ipv4, domain, md5, sha1, sha256, url, unknown
    """
    value = value.strip()
    for ioc_type, pattern in IOC_PATTERNS.items():
        if pattern.match(value):
            return ioc_type
    return "unknown"


def is_private_ip(ip):
    """Check if an IP is in a private/reserved range."""
    return any(r.match(ip) for r in PRIVATE_RANGES)


# ── Simulated Threat Intel Database ────────────────────────────
#
# In production, these would be real API calls to:
#   - AbuseIPDB:     https://api.abuseipdb.com/api/v2/check
#   - VirusTotal:    https://www.virustotal.com/api/v3/ip-addresses/{ip}
#   - AlienVault OTX: https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}
#
# For this portfolio project, we use a local database that
# simulates real API responses. This lets the script run
# without API keys while demonstrating the same logic.
#
# The README explains how to swap in real APIs with your own keys.

THREAT_DB = {
    "ipv4": {
        "203.0.113.66": {
            "abuseipdb": {"score": 95, "reports": 342, "categories": ["C2", "Botnet"]},
            "virustotal": {"malicious": 14, "suspicious": 3, "harmless": 55},
            "otx": {"pulse_count": 7, "tags": ["APT28", "cobalt-strike"]},
        },
        "198.51.100.10": {
            "abuseipdb": {"score": 78, "reports": 89, "categories": ["Data Exfiltration", "Malware"]},
            "virustotal": {"malicious": 8, "suspicious": 5, "harmless": 60},
            "otx": {"pulse_count": 3, "tags": ["exfiltration", "trojan"]},
        },
        "10.0.0.99": {
            "abuseipdb": {"score": 0, "reports": 0, "categories": []},
            "virustotal": {"malicious": 0, "suspicious": 0, "harmless": 70},
            "otx": {"pulse_count": 0, "tags": []},
        },
        "45.33.32.156": {
            "abuseipdb": {"score": 25, "reports": 15, "categories": ["Port Scan"]},
            "virustotal": {"malicious": 2, "suspicious": 1, "harmless": 68},
            "otx": {"pulse_count": 1, "tags": ["scanners"]},
        },
    },
    "domain": {
        "evil-c2-server.com": {
            "abuseipdb": {"score": 100, "reports": 500, "categories": ["C2", "Phishing"]},
            "virustotal": {"malicious": 25, "suspicious": 5, "harmless": 40},
            "otx": {"pulse_count": 12, "tags": ["APT", "phishing", "c2"]},
        },
        "suspicious-download.xyz": {
            "abuseipdb": {"score": 60, "reports": 30, "categories": ["Malware Distribution"]},
            "virustotal": {"malicious": 6, "suspicious": 8, "harmless": 55},
            "otx": {"pulse_count": 2, "tags": ["dropper", "malware"]},
        },
        "google.com": {
            "abuseipdb": {"score": 0, "reports": 0, "categories": []},
            "virustotal": {"malicious": 0, "suspicious": 0, "harmless": 75},
            "otx": {"pulse_count": 0, "tags": []},
        },
    },
    "hash": {
        "d41d8cd98f00b204e9800998ecf8427e": {
            "virustotal": {"malicious": 0, "suspicious": 0, "harmless": 60, "label": "Empty file (MD5)"},
            "otx": {"pulse_count": 0, "tags": []},
        },
        "e99a18c428cb38d5f260853678922e03": {
            "virustotal": {"malicious": 45, "suspicious": 5, "harmless": 10, "label": "Trojan.GenericKD"},
            "otx": {"pulse_count": 8, "tags": ["ransomware", "emotet"]},
        },
    },
}


def lookup_ioc(value, ioc_type):
    """
    Look up an IOC against threat intelligence sources.

    In production, replace this with actual API calls:

        # AbuseIPDB
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90}
        )

        # VirusTotal
        response = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VT_API_KEY}
        )
    """
    # All three hash types share one bucket; ipv4/domain use their own.
    bucket = "hash" if ioc_type in ("md5", "sha1", "sha256") else ioc_type
    return THREAT_DB.get(bucket, {}).get(value)


def calculate_risk_score(intel):
    """
    Calculate a unified risk score (0-100) from multiple sources.

    This is the scoring logic a SOC analyst would apply mentally.
    We make it explicit and consistent:

      - AbuseIPDB score is weighted heavily (direct abuse reports)
      - VirusTotal malicious count matters (multi-engine consensus)
      - OTX pulse count adds context (community intelligence)

    Score bands:
      0-20    CLEAN     — no known threats
      21-50   LOW       — some reports, likely false positive
      51-75   MEDIUM    — suspicious, worth investigating
      76-90   HIGH      — likely malicious, escalate
      91-100  CRITICAL  — confirmed threat, block immediately
    """
    score = 0

    if not intel:
        return 0, "UNKNOWN"

    # AbuseIPDB contribution (0-40 points)
    if "abuseipdb" in intel:
        abuse_score = intel["abuseipdb"]["score"]
        score += (abuse_score / 100) * 40

    # VirusTotal contribution (0-40 points)
    if "virustotal" in intel:
        vt = intel["virustotal"]
        total = vt["malicious"] + vt["suspicious"] + vt["harmless"]
        if total > 0:
            mal_ratio = (vt["malicious"] + vt["suspicious"] * 0.5) / total
            score += mal_ratio * 40

    # OTX contribution (0-20 points)
    if "otx" in intel:
        pulse_count = intel["otx"]["pulse_count"]
        # Cap at 10 pulses for max score
        score += min(pulse_count / 10, 1.0) * 20

    score = min(round(score), 100)

    # Assign severity band
    if score <= 20:
        severity = "CLEAN"
    elif score <= 50:
        severity = "LOW"
    elif score <= 75:
        severity = "MEDIUM"
    elif score <= 90:
        severity = "HIGH"
    else:
        severity = "CRITICAL"

    return score, severity


# ── IOC Enricher ───────────────────────────────────────────────

class IOCEnricher:
    """
    Main enrichment engine.

    Takes raw IOCs, classifies them, looks them up against
    threat intel sources, scores them, and produces a report.
    """

    def __init__(self):
        self.results = []
        self.stats = {
            "total_iocs": 0,
            "by_type": defaultdict(int),
            "by_severity": defaultdict(int),
            "skipped_private": 0,
            "not_found": 0,
        }

    def enrich(self, value):
        """Enrich a single IOC."""
        value = value.strip()
        if not value or value.startswith("#"):
            return

        self.stats["total_iocs"] += 1
        ioc_type = classify_ioc(value)
        self.stats["by_type"][ioc_type] += 1

        # Skip private IPs
        if ioc_type == "ipv4" and is_private_ip(value):
            self.stats["skipped_private"] += 1
            self.results.append({
                "ioc": value,
                "type": ioc_type,
                "risk_score": 0,
                "severity": "PRIVATE_IP",
                "note": "Private/reserved IP — not externally routable",
            })
            return

        # Skip unknown types
        if ioc_type == "unknown":
            self.results.append({
                "ioc": value,
                "type": "unknown",
                "risk_score": 0,
                "severity": "UNKNOWN",
                "note": "Could not classify this IOC",
            })
            return

        # Look up against threat intel
        intel = lookup_ioc(value, ioc_type)

        if intel is None:
            self.stats["not_found"] += 1
            self.results.append({
                "ioc": value,
                "type": ioc_type,
                "risk_score": 0,
                "severity": "NO_DATA",
                "note": "No threat intelligence data found",
                "intel": {},
            })
            return

        # Calculate risk score
        risk_score, severity = calculate_risk_score(intel)
        self.stats["by_severity"][severity] += 1

        self.results.append({
            "ioc": value,
            "type": ioc_type,
            "risk_score": risk_score,
            "severity": severity,
            "intel": intel,
        })

    def enrich_file(self, filepath):
        """Read IOCs from a file (one per line) and enrich each."""
        try:
            with open(filepath, "r") as f:
                for line in f:
                    self.enrich(line)
        except FileNotFoundError:
            print(f"Error: {filepath} not found.")
            sys.exit(1)

    def get_report(self):
        """Generate the enrichment report."""
        # Sort by risk score descending — highest threats first
        sorted_results = sorted(
            self.results,
            key=lambda r: r["risk_score"],
            reverse=True,
        )

        return {
            "analysis_time": datetime.now().isoformat(),
            "summary": {
                "total_iocs_processed": self.stats["total_iocs"],
                "by_type": dict(self.stats["by_type"]),
                "by_severity": dict(self.stats["by_severity"]),
                "private_ips_skipped": self.stats["skipped_private"],
                "no_data_found": self.stats["not_found"],
            },
            "results": sorted_results,
        }


# ── Main ───────────────────────────────────────────────────────

def main():
    print(f"Threat Intel IOC Enricher")
    print(f"{'='*55}")

    enricher = IOCEnricher()

    if len(sys.argv) > 1:
        # File mode: read IOCs from file
        filepath = sys.argv[1]
        print(f"Reading IOCs from: {filepath}\n")
        enricher.enrich_file(filepath)
    else:
        # Interactive mode: type IOCs manually
        print("Enter IOCs one per line (Ctrl+D to finish):\n")
        for line in sys.stdin:
            enricher.enrich(line)

    report = enricher.get_report()
    summary = report["summary"]

    # Console output
    print(f"\n{'='*55}")
    print(f"ENRICHMENT COMPLETE")
    print(f"{'='*55}")
    print(f"IOCs processed:  {summary['total_iocs_processed']}")
    print(f"Types:           {summary['by_type']}")
    print(f"Private skipped: {summary['private_ips_skipped']}")
    print(f"No data found:   {summary['no_data_found']}")

    if summary["by_severity"]:
        print(f"\nRisk breakdown:")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]:
            if sev in summary["by_severity"]:
                print(f"  {sev:10s}  {summary['by_severity'][sev]}")

    # Print detailed results
    print(f"\n── Results (sorted by risk) {'─'*28}")
    for r in report["results"]:
        score = r["risk_score"]
        severity = r["severity"]
        ioc = r["ioc"]
        ioc_type = r["type"]

        # Color-code severity in terminal
        if severity in ("CRITICAL", "HIGH"):
            marker = "!!!"
        elif severity == "MEDIUM":
            marker = " ! "
        else:
            marker = "   "

        print(f"  [{marker}] Score: {score:3d}/100  {severity:10s}  "
              f"{ioc_type:8s}  {ioc}")

        # Show intel details for notable findings
        if "intel" in r and r["intel"] and score > 20:
            intel = r["intel"]
            if "abuseipdb" in intel:
                abuse = intel["abuseipdb"]
                cats = ", ".join(abuse["categories"]) if abuse["categories"] else "none"
                print(f"           AbuseIPDB: score={abuse['score']}, "
                      f"reports={abuse['reports']}, categories=[{cats}]")
            if "virustotal" in intel:
                vt = intel["virustotal"]
                print(f"           VirusTotal: {vt['malicious']} malicious, "
                      f"{vt['suspicious']} suspicious, "
                      f"{vt['harmless']} harmless")
            if "otx" in intel:
                otx = intel["otx"]
                tags = ", ".join(otx["tags"]) if otx["tags"] else "none"
                print(f"           OTX: {otx['pulse_count']} pulses, "
                      f"tags=[{tags}]")

    # Save report
    output_file = "enrichment_report.json"
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\nFull report saved to: {output_file}")

    return report


if __name__ == "__main__":
    main()
