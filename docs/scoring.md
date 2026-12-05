# How scoring works

## What was wrong before

The first version averaged fixed weights (AbuseIPDB 40%, VirusTotal 40%,
OTX 20%) and counted a missing source as zero. AbuseIPDB only knows about IP
addresses, so a file hash could never score above 60. A hash flagged by 45 of
60 antivirus engines and named in 8 OTX pulses came out at **48/100, LOW
("likely false positive")**. That is the opposite of what a triage tool is for.

## Rules now

1. **No record, no vote.** A source that knows nothing about an IOC is left
   out. Zero AbuseIPDB reports means nobody reported it, not that it is clean.
2. **Each source with a record gives a signal from 0 to 1:**
   - AbuseIPDB: its abuse confidence divided by 100.
   - VirusTotal: `(malicious + 0.5 × suspicious) / N`, capped at 1. `N` is 10
     for file hashes and 5 for IPs, domains and URLs. Engine *count* is used,
     not the ratio, because a file 8 engines call malware is malware even if
     60 others have no signature for it.
   - OTX: pulse count divided by 10, capped at 1.
3. **Each source has a reliability:** AbuseIPDB 0.9, VirusTotal 0.9, OTX 0.6.
   OTX is lower because anyone can publish a pulse, and pulses often list
   benign infrastructure next to the bad.
4. **Two ways to combine, chosen with `--strategy`:**
   - `noisy_or` (default): `1 − Π(1 − reliability × signal)`. One strong
     source is enough; sources that agree push the score higher.
   - `weighted_mean`: `Σ reliability × signal / Σ reliability`. Disagreeing
     sources average out.
   With `noisy_or`, one source can never score above its own reliability
   (AbuseIPDB or VirusTotal alone: at most 90, HIGH). CRITICAL needs at least
   two independent sources to agree. That is deliberate: the "block
   immediately" band should never rest on one vendor's opinion.
5. **Allowlists cap, they don't erase.** If AbuseIPDB or OTX marks the IOC
   as known-good, the score is capped at 50 (top of LOW). Legitimate
   infrastructure such as cloud storage and URL shorteners gets abused all the
   time, so the score is capped rather than set to zero.

Every score comes with an explanation (`-v`, and in the JSON report) listing
what each source contributed.

## The numbers are not tuned yet

Every constant above is a reasoned starting point. Whether `noisy_or` beats
`weighted_mean`, and where the severity thresholds should sit, are questions
for the labelled evaluation. See [evaluation.md](evaluation.md).
