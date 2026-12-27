# Forensic pipeline operation

## What it does

The manual workflow reads one repository-relative file as inert bytes and creates JSON and Markdown reports. It does not launch the sample, install it, invoke embedded scripts, or attempt network communication.

The first run can be started with an empty sample path. That executes the unit tests and analyzes a tiny synthetic non-executable fixture, confirming the report pipeline works.

## Running an authorized sample

1. Open the Actions tab and select **Static executable analysis**.
2. Select **Run workflow**.
3. Supply a repository-relative path in `sample_path`.
4. Start the workflow and download the `cadeo-forensics-report` artifact when it completes.

Important: the current repository is public. Do not commit proprietary, personal, confidential, or third-party executable samples here. Keep the sample out of Git until the repository has been made private and authorization has been confirmed. For now, use the blank self-test option.

## Report contents

- SHA-256 and file size
- File signature guess and entropy
- PE architecture, timestamp, subsystem, entry point and image base
- PE section names, sizes and entropy
- Imported DLLs and imported symbol names
- Certificate-table presence (not signature validation)
- Bounded ASCII/UTF-16LE strings
- Heuristic Go, .NET, NSIS, UPX, webmail and selected API-string indicators

## Interpretation cautions

- A PE timestamp can be missing, forged or reproducible; it is not reliable proof of build date.
- High entropy can be caused by compression or encryption and is not by itself malicious.
- An import or string only indicates a reference, not that code path is executed.
- Go/NSIS/runtime markers can be absent from packed or stripped binaries.
- Certificate-table presence is not proof that the signature is valid or trusted.
- This is triage, not sandboxing, decompilation, source recovery or a malware verdict.

## Handling policy

Use only files you own or are authorized to inspect. Preserve the original file and its hash. Do not run unknown samples on a development workstation. Keep real samples and reports in access-controlled storage; artifacts in this initial workflow expire after seven days.
