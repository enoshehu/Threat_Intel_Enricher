# MISP integration

`threat_intel_enricher.py` is a [misp-modules](https://github.com/MISP/misp-modules)
expansion and hover module. It lets an analyst right-click an IP, domain, URL
or hash attribute in MISP and get the explained risk score.

## Install

```bash
# in the virtualenv misp-modules runs from
pip install threat-intel-enricher
cp threat_intel_enricher.py /path/to/misp-modules/misp_modules/modules/expansion/
sudo systemctl restart misp-modules
```

In MISP: **Administration → Server Settings & Maintenance → Plugin settings
→ Enrichment**, set `Plugin.Enrichment_threat_intel_enricher_enabled` to
true, and fill in the API keys you have.

## Limits

- The output is a single text attribute. Returning MISP objects with tags
  and sightings is on the roadmap (see NOTES.md).
- Each call is a fresh lookup with no cache shared between calls, so heavy
  hover use spends VirusTotal's free quota (4 lookups a minute) quickly.
- Tested against the module interface (`handler`, `introspection`,
  `version`) offline; not yet run inside a live MISP instance.
