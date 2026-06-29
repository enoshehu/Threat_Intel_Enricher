# Threat Intel IOC Enricher

Takes indicators of compromise (IPs, domains, file hashes) and queries them against threat intelligence sources to produce a risk-scored triage report. Simulates the SOC analyst workflow of alert enrichment and prioritization.

## What It Does

1. **Classifies** each IOC by type (IPv4, domain, MD5, SHA1, SHA256, URL)
2. **Enriches** against multiple threat intel sources (AbuseIPDB, VirusTotal, AlienVault OTX)
3. **Scores** risk 0-100 using weighted multi-source analysis
4. **Prioritizes** output by severity so analysts handle critical threats first

## Risk Scoring

| Score | Severity | Meaning |
|-------|----------|---------|
| 0-20 | CLEAN | No known threats |
| 21-50 | LOW | Some reports, likely false positive |
| 51-75 | MEDIUM | Suspicious, worth investigating |
| 76-90 | HIGH | Likely malicious, escalate |
| 91-100 | CRITICAL | Confirmed threat, block immediately |

Scoring weights: AbuseIPDB abuse score (40%), VirusTotal detection ratio (40%), OTX community pulses (20%).

## Usage

```bash
# Enrich IOCs from a file (one per line)
python3 enricher.py sample_iocs.txt

# Interactive mode (type IOCs, Ctrl+D to finish)
python3 enricher.py
```

## Sample Input

```
# sample_iocs.txt
203.0.113.66
evil-c2-server.com
e99a18c428cb38d5f260853678922e03
192.168.1.50
google.com
```

## Sample Output

```
[!!!] Score:  76/100  HIGH        domain    evil-c2-server.com
         AbuseIPDB: score=100, reports=500, categories=[C2, Phishing]
         VirusTotal: 25 malicious, 5 suspicious, 40 harmless
         OTX: 12 pulses, tags=[APT, phishing, c2]
[ ! ] Score:  61/100  MEDIUM      ipv4      203.0.113.66
         AbuseIPDB: score=95, reports=342, categories=[C2, Botnet]
[   ] Score:   0/100  PRIVATE_IP  ipv4      192.168.1.50
[   ] Score:   0/100  CLEAN       domain    google.com
```

## Connecting Real APIs

The script ships with a simulated threat database for demo purposes. To use real APIs, replace the `lookup_ioc()` function with actual HTTP calls:

```python
import requests

# AbuseIPDB (free: 1000 checks/day)
response = requests.get(
    "https://api.abuseipdb.com/api/v2/check",
    headers={"Key": "YOUR_API_KEY", "Accept": "application/json"},
    params={"ipAddress": ip, "maxAgeInDays": 90}
)

# VirusTotal (free: 4 requests/minute)
response = requests.get(
    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
    headers={"x-apikey": "YOUR_API_KEY"}
)
```

Sign up for free API keys at:
- [AbuseIPDB](https://www.abuseipdb.com/register)
- [VirusTotal](https://www.virustotal.com/gui/join-us)
- [AlienVault OTX](https://otx.alienvault.com/api)

## Tech Stack

- Python 3 (standard library only — no external dependencies)
- IOC classification via regex
- Multi-source threat intelligence aggregation
- Weighted risk scoring algorithm
- JSON-structured report output

## Project Structure

```
threat-intel-enricher/
├── enricher.py            # Main enrichment script
├── sample_iocs.txt        # Sample IOC list for testing
├── enrichment_report.json # Generated report (after running)
└── README.md
```

## License

MIT
