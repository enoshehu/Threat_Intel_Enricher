# Notes: scope, open questions and roadmap

## Deliberately out of scope

These came up in the project review and were skipped on purpose.

- **AI / LLM features.** None, by design. This is a classic threat-intel and
  detection-engineering project. An LLM summary layer would add nothing that
  can be measured and would blur what the project is about.
- **A web dashboard.** The output is meant to feed other tools (STIX, MISP,
  CSV into a SIEM). A dashboard is presentation work, not security work.
- **More intel sources before the first three are proven.** Every new source
  is another set of scoring constants to justify. In particular, abuse.ch
  (ThreatFox, URLhaus) is *not* added as a scoring source: it provides the
  evaluation's malicious labels, so scoring with it would grade the scorer
  against its own answer key.

## Not yet verified against the real world

The build environment had no access to the vendor APIs or the feeds, so these
are written from public documentation and tested offline only:

- Live response shapes of AbuseIPDB, VirusTotal and OTX. The test fixtures are
  hand-written (see `tests/fixtures/README.md`). **First thing to do with
  real keys:** run `threat-intel-enricher enrich sample_iocs.txt -v` and
  compare one real response per source with the fixtures.
- How OTX expects URL indicators to be encoded in the request path.
- Feed formats of Feodo Tracker, URLhaus, MalwareBazaar and Tranco, and
  whether abuse.ch now requires an Auth-Key for those downloads. The parsers
  are deliberately format-tolerant.
- The MISP module inside a running MISP instance.

## Next steps, in order

1. **Run the evaluation and publish the numbers** (`docs/evaluation.md`).
   Until then, the severity bands are reasoned guesses. Commit
   `data/eval/labeled.csv`, `results.jsonl` and `REPORT.md`.
2. **Tune from the results:** pick `noisy_or` or `weighted_mean`, VirusTotal
   saturation points and the severity thresholds, from the data. Keep a
   held-out half of the dataset so tuning isn't graded on its own training data.
3. **Benign IPs and hashes** for the false-positive side: hashes of
   known-clean software (e.g. a sample from NIST NSRL) and IPs of major
   cloud/CDN ranges.
4. **Time decay.** A report from two years ago should count less than one
   from yesterday. AbuseIPDB `lastReportedAt` and VirusTotal
   `last_analysis_date` are already collected.
5. **Re-record fixtures from real responses** (e.g. with vcrpy), with the
   API keys stripped, so the tests track the real API.

## Later ideas

- Email addresses as IOCs (sender addresses in phishing).
- `ip:port` and CIDR ranges in extraction.
- AbuseIPDB report categories (needs the `verbose` flag; larger responses).
- MISP module returning MISP objects with tags instead of plain text.
- A second integration: TheHive/Cortex analyzer, or a Splunk lookup.
- `.env` file support for API keys.
