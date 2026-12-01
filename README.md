# IOC Enricher

[![CI](https://github.com/enoshehu/Threat_Intel_Enricher/actions/workflows/ci.yml/badge.svg)](https://github.com/enoshehu/Threat_Intel_Enricher/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

A command-line triage tool for SOC work. Give it a list of IPs, domains, URLs and file
hashes from an alert, and it looks each one up in **AbuseIPDB**, **VirusTotal** and
**AlienVault OTX**, combines the answers into a 0–100 risk score, and sorts the list so
the indicators that need attention come first.

```text
$ ioc-enrich --demo sample_iocs.txt
SCORE  SEVERITY  TYPE    INDICATOR                                  EVIDENCE
  100  CRITICAL  domain  c2-panel.example                           VT 12/94 · OTX 12 pulses [c2, phishing, qakbot]
   94  CRITICAL  ipv4    203.0.113.66                               AbuseIPDB 100% (342 reports) · VT 14/94 · OTX 7 pulses [cobalt-strike, c2, botnet]
   80  HIGH      url     http://invoice-portal.test/login.php       VT 9/94 · OTX 4 pulses [phishing, credential-harvesting]
   80  HIGH      md5     44d88612fea8a8f36de82e1278abb02f           VT 62/71 eicar/test · OTX 3 pulses [eicar, test-file]
   62  MEDIUM    ipv4    198.51.100.10                              AbuseIPDB 78% (89 reports) · VT 2/94 · OTX 0 pulses
   ...
    -  SKIPPED   ipv4    10.0.0.99                                  private address (internal network); not sent to external services
    -  NO_DATA   domain  unseen-domain.example                      no source has a record of this indicator
    -  INVALID   unknown 999.999.999.999                            not a recognised IP, domain, URL or hash
```

## What it handles

- **Defanged input.** `hxxp://evil[.]example`, `198.51.100[.]10` and similar notations
  from tickets and reports are refanged before lookup. The original text is kept in the
  JSON report.
- **Strict classification.** IPv4 and IPv6 are validated with Python's `ipaddress`
  module, so `999.999.999.999` is rejected rather than queried. Hashes are recognised by
  length (MD5, SHA-1, SHA-256), and duplicates are removed after normalisation.
- **No internal data leaks.** Private, loopback, link-local and other non-routable
  addresses are never sent to a third-party service.
- **Partial failures.** If one source times out or runs out of quota, the indicator is
  still scored from the others, and the report shows the coverage (`2/3`) and the error.
- **API limits.** VirusTotal's free tier allows 4 requests a minute, and the tool paces
  itself to stay under it. `--cache` stores answers on disk so re-running a list does
  not spend quota again.
- **Pipelines.** JSON and CSV output, and `--fail-on HIGH` returns exit code 2 when any
  indicator reaches that severity, which makes it usable as a step in a SOAR playbook or CI job.

## Quick start

No dependencies beyond the Python 3.10+ standard library.

```bash
git clone https://github.com/enoshehu/Threat_Intel_Enricher.git
cd Threat_Intel_Enricher
python -m pip install -e .

# Runs without API keys using bundled sample responses
ioc-enrich --demo sample_iocs.txt
```

### Live lookups

Create free accounts and export the keys:

| Source | Covers | Free tier | Variable |
|---|---|---|---|
| [AbuseIPDB](https://www.abuseipdb.com/register) | IPv4, IPv6 | 1,000 checks/day | `ABUSEIPDB_API_KEY` |
| [VirusTotal](https://www.virustotal.com/gui/join-us) | IPs, domains, URLs, hashes | 4 requests/min, 500/day | `VT_API_KEY` |
| [AlienVault OTX](https://otx.alienvault.com/) | IPs, domains, URLs, hashes | key optional | `OTX_API_KEY` |

```bash
export ABUSEIPDB_API_KEY=...
export VT_API_KEY=...

ioc-enrich alerts.txt                                   # table on screen
ioc-enrich alerts.txt -f json -o report.json            # full report
cat alerts.txt | ioc-enrich -f csv --cache .ioc-cache.json
ioc-enrich alerts.txt --sources abuseipdb,otx           # skip VirusTotal
ioc-enrich alerts.txt --fail-on HIGH || echo "escalate"
```

Sources without a key are skipped with a warning. Nothing is ever written to disk
except the report and the optional cache.

## How the score works

Every source answer is first turned into a number between 0 (no evidence) and 1 (strong
evidence):

| Source | Normalisation | Weight |
|---|---|---|
| AbuseIPDB | abuse confidence score ÷ 100 | 0.4 |
| VirusTotal | (malicious + ½ × suspicious) ÷ 10, capped at 1 | 0.4 |
| OTX | pulse count ÷ 10, capped at 1 | 0.2 |

VirusTotal is measured against ten engines, not against the total number of engines.
Fourteen detections out of 94 are a strong signal, even though they are only 15% of the total.

The final score is the weighted average **over the sources that answered**, with two
adjustments:

1. **Missing sources do not count as zero.** A file hash cannot be checked in
   AbuseIPDB. The first version of this tool treated that as "0% abuse" and scored a
   hash flagged by 45 antivirus engines as LOW. Weights are now re-normalised.
2. **One strong signal is not averaged away, but cannot reach CRITICAL alone.** A
   fresh C2 address often has many AbuseIPDB reports and no VirusTotal detections yet.
   The score is at least 80% of the strongest single signal, and it is capped at 80
   (HIGH) unless at least two sources report evidence.

| Score | Severity | Suggested action |
|---|---|---|
| 91–100 | CRITICAL | Confirmed by several sources, so block it and open an incident |
| 76–90 | HIGH | Likely malicious, so escalate it |
| 51–75 | MEDIUM | Suspicious, so investigate the context |
| 21–50 | LOW | Weak or old signals |
| 0–20 | CLEAN | Nothing known |

The weights and thresholds are a reasoned starting point, not a calibrated model. They
live in [`sources.py`](src/ioc_enricher/sources.py) and
[`scoring.py`](src/ioc_enricher/scoring.py) and are covered by tests that pin the
behaviour described above.

## Design

```text
input lines ─► parse (refang, classify, dedupe) ─► skip private IPs
                                                     │
                       ┌─────────────────────────────┼──────────────────────────┐
                  AbuseIPDB                     VirusTotal                     OTX
               request() / parse()          request() / parse()        request() / parse()
                       └──────────── transport (HTTP | demo fixture | cache) ───┘
                                                     │
                                  risk_score() ─► sort ─► table / JSON / CSV
```

Each source only builds a request and parses a response. Fetching happens in a separate
transport, so the demo mode replays recorded response shapes through **the same parsers**
used for live data, and the tests can inject failures without touching the network.

```text
src/ioc_enricher/
├── ioc.py               refanging, classification, routability checks
├── sources.py           AbuseIPDB, VirusTotal, OTX; HTTP, fixture and cache transports
├── scoring.py           score combination and severity bands
├── enrich.py            per-indicator workflow and error handling
├── cli.py               argument parsing and output formats
└── demo_responses.json  sample responses for --demo
tests/                   37 unit tests, no network access
```

## Tests

```bash
python -m pip install -e '.[dev]'
python -m unittest discover -s tests -v
ruff check src tests
```

CI runs the suite on Python 3.10, 3.12 and 3.13 and checks that the demo run flags the
CRITICAL sample.

## Limitations

- The demo data is invented. Addresses come from the RFC 5737 documentation ranges and
  domains use reserved `.example`/`.test` names, so no real host is labelled malicious.
  The EICAR and empty-file hashes are real test values.
- Popular, legitimate domains sometimes appear in OTX pulses as context, not as threats.
  This is why OTX has the lowest weight.
- Reputation is a lead, not a verdict. Shared hosting and CDN addresses can carry reports
  that have nothing to do with the alert being investigated.

## License

[MIT](LICENSE) © Enea Shehu
