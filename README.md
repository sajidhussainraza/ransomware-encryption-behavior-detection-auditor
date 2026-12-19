<p align="center">
  <img src="assets/banner.svg" alt="Ransomware Encryption Behavior Detection Auditor banner" width="1280">
</p>

<h1 align="center">Ransomware Encryption Behavior Detection Auditor</h1>

<p align="center"><strong>Audit declared detection coverage for ransomware encryption behaviour: mass file modification, entropy spikes, shadow-copy deletion, ransom-note drops and canary files. Dependency-free Python CLI.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

Encryption is loud at the filesystem. Detect the noise early. This tool turns a declared detection program posture into a scored,
ranked fix list a reviewer can gate in CI, instead of a spreadsheet nobody
re-reads. Domain: ransomware.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never connects to a live system, probes
> a host, or touches the network, and has no network code at all. All
> shipped samples are synthetic.

## Quick start

```bash
python3 ransomware_encryption_behavior_detection_auditor.py examples/sample-hardened.json
python3 ransomware_encryption_behavior_detection_auditor.py examples/sample-exposed.json --format json
python3 ransomware_encryption_behavior_detection_auditor.py examples/sample-critical.json --format csv --output report.csv
python3 ransomware_encryption_behavior_detection_auditor.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Expected outputs for every sample are shipped beside the
inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organization",
  "detection_programs": [
    {"id": "detection-program-1", "criticality": "critical",
     "mass_modification_alerted": true, "entropy_spikes_monitored": false}
  ]
}
```

Each detection program declares the controls below as true/false (missing counts
as false). `criticality` is one of critical, high, medium, low and weights
that item in the overall score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `mass_modification_alerted` | critical | 20 | Mass file modification not alerted |
| `entropy_spikes_monitored` | critical | 18 | Entropy spikes not monitored |
| `shadow_copy_deletion_alerted` | high | 14 | Shadow-copy deletion not alerted |
| `canary_files_deployed` | high | 12 | No canary files deployed |
| `ransom_note_drops_detected` | high | 12 | Ransom-note drops not detected |
| `extension_change_tracking` | medium | 10 | Extension changes not tracked |
| `process_lineage_captured` | medium | 8 | Encryptor lineage not captured |
| `detection_drilled` | low | 6 | Encryption detection never drilled |

## Scoring

Per item: earned weight / 100. Overall: criticality-weighted average.
Grades A (90+) to F (below 40); verdicts HARDENED, SUPERVISED, EXPOSED,
UNGUARDED, CRITICAL. See `docs/scoring.md`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
https://cyberlegends.org

## License

MIT. See `LICENSE`.
