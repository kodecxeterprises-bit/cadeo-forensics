# Forensic pipeline operation

## What it does

The manual workflow reads one repository-relative file as inert bytes and creates JSON and Markdown reports. It does not launch the sample, install it, invoke embedded scripts, or attempt network communication.

The first run can be started with an empty sample path. That executes the unit tests and analyzes a tiny synthetic non-executable fixture, confirming the report pipeline works.

## Running an authorized sample

1. Open the Actions tab and select **Static executable analysis**.
2. Select **Run workflow**.
3. Supply a repository-relative path in `sample_path`.
4. Start the workflow and download the `cadeo-forensics-report` artifact when it completes.

Important: the repository may be public during initial setup. Do not commit proprietary, personal, confidential, or third-party executable samples. Keep real samples and detailed reports in access-controlled storage.

## Report contents

- SHA-256 and file size
- File signature guess and entropy
- PE architecture, timestamp, subsystem, entry point and image base
- PE section names, sizes and entropy
- Imported DLLs and imported symbol names
- Certificate-table presence (not signature validation)
- Bounded ASCII/UTF-16LE strings
- Heuristic Go, .NET, NSIS, UPX, webmail and selected API-string indicators

## Deep inspection add-on

The GitHub Actions workflow is intentionally a lightweight, dependency-controlled triage step. For a deeper, still non-executing review, an analyst can use trusted local tools against a preserved copy:

- `go version -m sample.exe` to read Go build metadata and module versions.
- `strings` plus targeted searches for package paths, source paths, feature labels and network indicators.
- `objdump -p` to inspect PE headers and imported DLLs/symbols.
- A PE-aware Authenticode verifier (for example, SignTool on Windows or an equivalent trusted verifier) to validate the signed image digest, signer signature and certificate chain.
- An NSIS-aware extractor in an isolated analysis environment to inventory installer payload files without running the installer.

Record which tool and version produced each result. A certificate table or embedded certificate is not itself proof of a valid signature. A successful signature check is also not a malware verdict.

## Interpretation cautions

- A PE timestamp can be missing, forged or reproducible; it is not reliable proof of build date.
- High entropy can be caused by compression or encryption and is not by itself malicious.
- An import or string only indicates a reference, not that code path is executed.
- Go/NSIS/runtime markers can be absent from packed or stripped binaries.
- Go build metadata and retained function-name strings can reveal dependencies and program structure, but they do not reconstruct original source code.
- An installer stub's metadata does not describe every file in its compressed payload.
- Static analysis is triage, not sandboxing, decompilation, source recovery or a malware verdict.

## Handling policy

Use only files you own or are authorized to inspect. Preserve the original file and its hash. Do not run unknown samples on a development workstation. Keep real samples and reports in access-controlled storage; artifacts in the initial workflow expire after seven days.
