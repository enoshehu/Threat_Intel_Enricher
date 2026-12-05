# Measuring the scorer against labelled data

A risk score is only worth something if high scores mean bad and low scores
mean good. This is how to measure that.

## The protocol

```bash
# 1. Download the public label feeds into data/eval/raw/
threat-intel-enricher eval fetch

# 2. Sample a frozen, labelled dataset (fixed seed, so it can be rebuilt)
threat-intel-enricher eval build --per-source 100 -o data/eval/labeled.csv

# 3. Look every row up. Slow: VirusTotal's free tier is 4 lookups a minute
#    and 500 a day. Resumable: run it again and it carries on.
threat-intel-enricher eval collect data/eval/labeled.csv -o data/eval/results.jsonl

# 4. Score offline, as many times as you like, with no API calls
threat-intel-enricher eval score data/eval/results.jsonl -o data/eval/REPORT.md
```

Commit `labeled.csv`, its `.meta.json`, `results.jsonl` and `REPORT.md`
together, so anyone can re-score the exact same answers.

| feed | label | type | url |
|---|---|---|---|
| Feodo Tracker | malicious | IPv4 (botnet C2) | feodotracker.abuse.ch |
| URLhaus | malicious | URL (malware distribution) | urlhaus.abuse.ch |
| MalwareBazaar | malicious | SHA256 (malware samples) | bazaar.abuse.ch |
| Tranco top 10k | benign | domain | tranco-list.eu |

abuse.ch may require a free Auth-Key for downloads. If `eval fetch` gets
HTTP 401/403, set `ABUSECH_AUTH_KEY` or download the files by hand into
`data/eval/raw/` (named `feodo.*`, `urlhaus.*`, `malwarebazaar.*`, `tranco.*`).

## What the report contains

- Precision, recall and false-positive rate when flagging at MEDIUM, HIGH and
  CRITICAL.
- **Headline:** recall at a false-positive rate of 1% or less. This is what
  matters in a SOC queue, where false positives are what burn analysts out.
- Best F1 and its threshold.
- `noisy_or` against `weighted_mean` on the same answers.
- Coverage: the share of each feed any source had a record for. A miss
  caused by "nobody knows this IOC" is a different problem from a miss caused
  by bad scoring.

IOCs whose lookup failed (quota, network) are left out and counted, so an
exhausted API quota does not show up as missed detections.

## Known biases (also printed in every report)

- **Label leakage.** VirusTotal and OTX ingest abuse.ch feeds, so recall
  measured on abuse.ch labels is an upper bound.
- **Popular ≠ clean.** Some Tranco domains host abuse (shared hosting,
  file-sharing sites), so the false-positive rate is slightly pessimistic.
- **Benign data covers domains only.** There is no good public list of
  known-good IPs or hashes. Add your own with
  `eval build --extra clean_hashes.txt:benign:own-software`.
- **Time.** A score reflects what the sources knew on the collection date.

## Status

The harness is built and unit-tested. **No real numbers have been published
yet**: they need a collection run with real API keys (about two days of
VirusTotal free-tier quota for 400 IOCs).
