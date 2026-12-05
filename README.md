# threat-intel-enricher

Looks up indicators of compromise (IPs, domains, URLs, file hashes) in
AbuseIPDB, VirusTotal and AlienVault OTX, and ranks them by risk so an analyst
handles the worst first.

> Work in progress: this README is rewritten as each part of the overhaul lands.

## Quick start

```bash
pip install -e .
export ABUSEIPDB_API_KEY=...   # https://www.abuseipdb.com/register
export VT_API_KEY=...          # https://www.virustotal.com/gui/join-us
export OTX_API_KEY=...         # https://otx.alienvault.com/api
threat-intel-enricher enrich sample_iocs.txt -o report.json
```

Any source without a key is skipped with a warning. Answers are cached in
`~/.cache/threat-intel-enricher/` for a day, so re-runs don't spend API quota.
The tool only looks indicators up: it never submits URLs or files.

## License

MIT
