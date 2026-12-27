# Cadeo Forensics

A local-first, authorized static-analysis workspace supporting **Cadeo Email Intelligence**, a product for Cadeo Resources.

## Current capabilities

- SHA-256 hashing, file size and file-signature hints
- PE architecture, timestamp, subsystem, entry point and image base
- PE sections, entropy, imports and certificate-table presence
- Bounded ASCII and UTF-16LE string extraction
- Heuristic Go, .NET, NSIS, UPX, webmail and selected API-string indicators
- JSON and Markdown reports
- Manual GitHub Actions workflow with a harmless self-test mode

## Run the pipeline

Open **Actions → Static executable analysis → Run workflow**. Leave `sample_path` blank to run unit tests and the synthetic self-test. To inspect a real sample, provide its repository-relative path.

**This repository is currently public. Do not commit proprietary, personal, confidential or third-party executable samples here.** The real-sample mode is ready for use once samples can be stored in an appropriately access-controlled repository.

See [docs/PIPELINE.md](docs/PIPELINE.md) for usage and interpretation notes.

## Safety and provenance

- Samples are read as data and are never executed by this workflow.
- Treat all samples as untrusted; prefer isolated, offline analysis.
- Record hashes, tool versions, commands and limitations.
- Analyze only software you own or are authorized to inspect, and respect applicable law and license terms.
- Static analysis does not recreate original source code. Decompiled output and pseudocode are approximate representations.
- Heuristic markers are not proof of behavior and this tool does not issue malware verdicts.

## Related product

See [Cadeo Email Intelligence](https://github.com/kodecxeterprises-bit/cadeo-email-intelligence) for the independently developed Windows application.
