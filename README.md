# Cadeo Forensics

A local-first, authorized static-analysis workspace supporting **Cadeo Email Intelligence**, a product for Cadeo Resources.

## Purpose

Inventory and inspect Windows executable samples without running them. Produce reproducible, evidence-based reports to guide an independently implemented product.

## Initial analysis scope

- SHA-256 hashing and file inventory
- PE headers, sections, imports, resources, and version metadata
- Extracted strings and compiler/runtime indicators
- Go build metadata and symbol indicators where present
- Installer/package indicators (including NSIS) where present
- JSON and Markdown reports retained as workflow artifacts

## Safety and provenance

- Never execute submitted samples in GitHub Actions.
- Treat all samples as untrusted. Prefer isolated, offline analysis.
- Record hashes, tool versions, commands, and limitations.
- Do not upload proprietary or sensitive samples to this repository unless its visibility and authorization have been reviewed.
- Static analysis does not recreate original source code. Decompiled output and pseudocode are approximate representations.
- Analyze only software you own or are authorized to inspect, and respect applicable law and license terms.

## Planned workflow

A manually triggered GitHub Actions workflow will inspect an explicitly supplied sample or a safely stored test fixture, then publish a downloadable report artifact. Binary samples should not be committed to a public repository.

## Related product

See [Cadeo Email Intelligence](https://github.com/kodecxeterprises-bit/cadeo-email-intelligence) for the independently developed Windows application.
