# threat-intel-enricher

[![CI](https://github.com/enoshehu/Threat_Intel_Enricher/actions/workflows/ci.yml/badge.svg)](https://github.com/enoshehu/Threat_Intel_Enricher/actions/workflows/ci.yml)

Pulls indicators of compromise out of alerts, reports, emails and PDFs, looks
them up in **AbuseIPDB**, **VirusTotal** and **AlienVault OTX**, and ranks them
by an explained 0-100 risk score. The output goes where a SOC needs it: the
console, JSON/CSV, a **STIX 2.1** bundle, or straight into **MISP**.

The scoring comes with a harness that measures its precision and recall on
labelled public data. See [Accuracy](#accuracy) for where that stands.

## Quick start

```bash
pip install -e .                       # add [pdf] to read PDF reports
export ABUSEIPDB_API_KEY=...           # free: https://www.abuseipdb.com/register
export VT_API_KEY=...                  # free: https://www.virustotal.com/gui/join-us
export OTX_API_KEY=...                 # free: https://otx.alienvault.com/api

threat-intel-enricher extract tests/fixtures/alert.txt   # no keys needed
threat-intel-enricher enrich sample_iocs.txt -v
threat-intel-enricher enrich phishing.eml -o iocs.stix   # STIX for your TIP
```

A source without a key is skipped with a warning.

## What goes in

| input | what is extracted |
|---|---|
| IOC list, alert text, ticket, report (`.txt`, `.md`, stdin) | IPv4, IPv6, domains, URLs, MD5/SHA1/SHA256 |
| `.eml` | infrastructure headers (`Received`, `From`, `Reply-To`...), body text, HTML link targets, and hashes of every attachment |
| `.pdf` | text of every page (`pip install -e .[pdf]`) |
| `.html` | text plus every `href`/`src`/`action` |

Parsing handles what real indicators look like:

- **Defanged notation** is refanged: `hxxps[:]//evil[.]com`, `evil(.)com`,
  `evil[dot]com`.
- **IPs** are validated with `ipaddress`. `999.1.1.1` is rejected. Private,
  loopback, link-local, CGNAT, documentation and multicast addresses are
  marked `NON_ROUTABLE` and **never sent to any API**.
- **Domains** are checked against the Public Suffix List (bundled, no network
  access), so `mail.evil-c2.co.uk` works and `invoice.pdf` is not a domain.
- **File names that are also valid domains** (`setup.zip`, `run.py`, since
  .zip and .py are real TLDs) are kept only if defanged or alone on a line;
  otherwise they're reported as skipped. `--keep-ambiguous` keeps them all.
- 32/40/64-character runs of digits only are treated as IDs, not hashes.

## What comes out

```
[!!!]  90/100  HIGH         sha256  275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
          VirusTotal: 62 malicious, 0 suspicious, 0 harmless, 8 undetected, label=eicar/test
          why: VirusTotal 62 malicious + 0 suspicious of 70 engines (saturates at 10) -> signal 1.00 x reliability 0.90
          why: otx: no record (not counted)
          why: noisy_or combination -> 90
[   ]   0/100  NON_ROUTABLE ipv4    10.0.0.99
          note: private, reserved or documentation range
```
*(Real output of `enrich -v`, with the VirusTotal answer taken from the test fixtures.)*

| flag | output |
|---|---|
| `-o report.json` | everything, including each source's normalised answer and the score explanation |
| `-o report.csv` | one row per IOC, for a SIEM lookup table |
| `-o report.stix` | STIX 2.1 Indicators at or above `--min-severity` (default MEDIUM), score as STIX `confidence` |

Labels: `CLEAN` 0-20, `LOW` 21-50, `MEDIUM` 51-75, `HIGH` 76-90,
`CRITICAL` 91-100, plus `NO_DATA` (no source knows it), `NOT_CHECKED` (no
configured source supports the type), `NON_ROUTABLE`, `UNKNOWN`, `ERROR`.

## Scoring

Full reasoning in [docs/scoring.md](docs/scoring.md). In short:

- A source with **no record doesn't vote**. (The original version counted it
  as zero, which capped every file hash at 60. A hash flagged by 45 of 60 AV
  engines scored 48, "LOW".)
- Each source with a record gives a signal from 0 to 1 and has a reliability.
  By default they combine by **noisy-OR**: one strong source is enough, and
  agreeing sources raise the score. `--strategy weighted_mean` is the
  alternative.
- No single source can push a score past its own reliability (0.9, so 90:
  HIGH). **CRITICAL needs at least two sources to agree.**
- Being allowlisted by AbuseIPDB or OTX **caps** the score at 50 rather than
  zeroing it, because legitimate infrastructure gets abused too.
- Every score comes with an explanation (`-v`, and in JSON and STIX).

## Accuracy

```bash
threat-intel-enricher eval fetch      # abuse.ch feeds (malicious) + Tranco (benign)
threat-intel-enricher eval build      # seeded, frozen, labelled sample
threat-intel-enricher eval collect data/eval/labeled.csv   # slow; resumable
threat-intel-enricher eval score data/eval/results.jsonl   # offline, repeatable
```

The report gives precision, recall and false-positive rate at each severity
band, **recall at ≤1% false positives**, best F1, a noisy-OR vs weighted-mean
comparison, per-feed coverage, and the dataset's known biases. Most
importantly, VirusTotal and OTX ingest abuse.ch data, so measured recall is an
upper bound. Protocol: [docs/evaluation.md](docs/evaluation.md).

**Status: the harness is built and tested, but no numbers are published
yet.** A run needs real API keys and about two days of VirusTotal free-tier
quota for 400 IOCs. Until then, the severity thresholds are reasoned
defaults, not measured ones.

## MISP

[`integrations/misp/`](integrations/misp/) is a misp-modules expansion and
hover module: right-click an attribute in MISP and get the explained score.

## Operational security

- **Lookups only.** Nothing is ever submitted to VirusTotal. Submitting a URL
  or file shares it with every VirusTotal subscriber, possibly including the
  attacker.
- Non-routable values never leave the machine.
- API keys are read from environment variables only and never written to
  reports or the cache.
- The cache (`~/.cache/threat-intel-enricher/`, 24 h TTL) records which
  indicators you investigated. Treat it as sensitive. Use `--no-cache` or
  `--cache PATH` to control it.
- Per-source rate limits (VirusTotal free tier: one call every 15 s), retries
  with backoff, `Retry-After` on HTTP 429, and a source whose key is rejected
  is disabled for the rest of the run instead of being hammered.

## Development

```bash
pip install -e ".[dev]"
pytest          # offline; fixtures are hand-written from the API docs
ruff check .
mypy src
```

CI runs all three on Python 3.10-3.13.

```
src/threat_intel_enricher/
├── cli.py              extract | enrich | eval {fetch,build,collect,score}
├── ioc.py              refanging, classification, Public Suffix List
├── extract.py          free text, .eml, .pdf, .html
├── sources/            AbuseIPDB, VirusTotal, OTX clients; rate limiting, retries
├── cache.py            SQLite answer cache
├── enricher.py         concurrent lookups
├── scoring.py          explained scoring, two strategies
├── report.py           console, JSON, CSV
├── stix.py             STIX 2.1 export
└── evaluation/         labelled dataset, metrics, report
integrations/misp/      MISP expansion module
docs/                   scoring and evaluation write-ups
```

What's out of scope, what's unverified, and what's next: [NOTES.md](NOTES.md).

## License

MIT
