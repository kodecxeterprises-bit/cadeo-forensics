#!/usr/bin/env python3
"""Conservative, non-executing Windows executable triage for Cadeo Forensics."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import pefile
except ImportError:
    pefile = None

MAX_SAMPLE_BYTES = 250 * 1024 * 1024
MAX_REPORTED_STRINGS = 250
STRING_MIN_LENGTH = 6
API_MARKERS = {
    "powershell": "PowerShell reference",
    "cmd.exe": "Windows command shell reference",
    "wscript": "Windows Script Host reference",
    "cscript": "Windows Script Host reference",
    "virtualalloc": "Memory allocation API reference",
    "writeprocessmemory": "Process memory write API reference",
    "createremotethread": "Remote thread API reference",
    "urldownloadtofile": "URL download API reference",
    "winhttp": "WinHTTP reference",
    "internetopen": "WinINet reference",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for value in data:
        counts[value] += 1
    size = len(data)
    return round(-sum((count / size) * math.log2(count / size)
                      for count in counts if count), 4)


def extract_strings(data: bytes) -> list[str]:
    found: set[str] = set()
    minimum = str(STRING_MIN_LENGTH).encode()
    for match in re.finditer(rb"[\x20-\x7e]{" + minimum + rb",}", data):
        found.add(match.group().decode("ascii", errors="replace"))
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){" + minimum + rb",}", data):
        found.add(match.group().decode("utf-16le", errors="replace"))
    return sorted(found, key=str.casefold)[:MAX_REPORTED_STRINGS]


def indicators(data: bytes, strings: list[str]) -> dict[str, Any]:
    raw = data.lower()
    text = "\n".join(strings).lower()
    result = {
        "go_runtime_markers": any(x in raw for x in
                                  (b" go build info", b"runtime.main", b"runtime.goexit")),
        "go_pclntab_marker": any(x in data for x in
                                 (b"\xfb\xff\xff\xff", b"\xfa\xff\xff\xff")),
        "nsis_markers": any(x in raw for x in (b"nullsoftinst", b"nsis")),
        "dotnet_markers": b"bsjb" in raw or b"mscoree.dll" in raw,
        "upx_markers": any(x in raw for x in (b"upx0", b"upx1", b"upx!")),
        "email_or_webmail_terms": [x for x in
            ("roundcube", "zimbra", "outlook web access", "owa") if x in text],
        "api_string_matches": [label for marker, label in API_MARKERS.items() if marker in text],
        "interpretation": "Heuristic string/signature matches only; not proof of behavior or malware.",
    }
    return result


def inspect_pe(data: bytes) -> dict[str, Any]:
    if not data.startswith(b"MZ"):
        return {"is_pe": False, "reason": "DOS MZ signature not present"}
    if pefile is None:
        raise RuntimeError("Install dependencies with: pip install -r requirements.txt")
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as exc:
        return {"is_pe": False, "parse_error": str(exc)}

    machines = {0x014C: "x86", 0x8664: "x64", 0x01C0: "ARM",
                0x01C4: "ARMv7", 0xAA64: "ARM64"}
    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        names = []
        for item in entry.imports:
            names.append(item.name.decode("utf-8", "replace") if item.name
                         else "ordinal:" + str(item.ordinal))
        imports.append({"dll": entry.dll.decode("utf-8", "replace"),
                        "symbols": names[:300]})

    sections = []
    for section in pe.sections:
        sections.append({
            "name": section.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": int(section.Misc_VirtualSize),
            "raw_size": int(section.SizeOfRawData),
            "entropy": entropy(section.get_data()),
            "characteristics": hex(section.Characteristics),
        })

    timestamp = int(pe.FILE_HEADER.TimeDateStamp)
    try:
        timestamp_utc = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        timestamp_utc = None
    cert = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    result = {
        "is_pe": True,
        "machine": machines.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "timestamp_epoch": timestamp,
        "timestamp_utc": timestamp_utc,
        "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "characteristics": hex(pe.FILE_HEADER.Characteristics),
        "certificate_table": {
            "present": bool(cert.VirtualAddress and cert.Size),
            "file_offset": int(cert.VirtualAddress),
            "size": int(cert.Size),
            "validation": "Not validated; presence does not prove signature validity.",
        },
        "sections": sections,
        "imports": imports,
        "import_dll_count": len(imports),
        "import_symbol_count": sum(len(x["symbols"]) for x in imports),
    }
    pe.close()
    return result


def analyze(path: Path) -> dict[str, Any]:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError("Input must be a regular file.")
    size = resolved.stat().st_size
    if size <= 0:
        raise ValueError("Input file is empty.")
    if size > MAX_SAMPLE_BYTES:
        raise ValueError("Input exceeds the 250 MiB safety limit.")
    data = resolved.read_bytes()
    strings = extract_strings(data)
    if data.startswith(b"MZ"):
        magic = "PE/DOS MZ"
    elif data.startswith(b"\x7fELF"):
        magic = "ELF"
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        magic = "Mach-O"
    else:
        magic = "unknown"
    return {
        "schema_version": "1.0",
        "tool": "Cadeo Forensics static analyzer",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "sample": {"file_name": resolved.name, "size_bytes": size,
                   "sha256": sha256_file(resolved), "magic_guess": magic,
                   "whole_file_entropy": entropy(data)},
        "pe": inspect_pe(data),
        "indicators": indicators(data, strings),
        "strings": strings,
        "limitations": [
            "Sample was read as data and was not executed.",
            "String/signature matches are heuristic clues, not proof of behavior.",
            "Certificate-table presence is reported; signature validation is not performed.",
            "This report does not recover original source code.",
            "No malware verdict is produced.",
        ],
    }


def write_reports(report: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", report["sample"]["file_name"])[:80]
    stem = name or "sample"
    json_path = output_dir / (stem + ".json")
    md_path = output_dir / (stem + ".md")
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")

    sample, pe = report["sample"], report["pe"]
    lines = [
        "# Static analysis: " + sample["file_name"], "",
        "- SHA-256: " + sample["sha256"],
        "- Size: " + format(sample["size_bytes"], ",") + " bytes",
        "- File signature guess: " + sample["magic_guess"],
        "- Whole-file entropy: " + str(sample["whole_file_entropy"]),
        "- PE parsed: " + str(bool(pe.get("is_pe"))),
    ]
    if pe.get("is_pe"):
        lines += [
            "- Architecture: " + pe["machine"],
            "- PE timestamp UTC: " + str(pe["timestamp_utc"]),
            "- Entry point RVA: " + pe["entry_point_rva"],
            "- Imported DLLs: " + str(pe["import_dll_count"]),
            "- Imported symbols: " + str(pe["import_symbol_count"]),
            "- Certificate table present: " + str(pe["certificate_table"]["present"]),
            "", "## Sections", "",
            "| Name | Virtual size | Raw size | Entropy |",
            "|---|---:|---:|---:|",
        ]
        for section in pe["sections"]:
            lines.append("| {name} | {virtual_size} | {raw_size} | {entropy} |".format(**section))
        lines += ["", "## Imported libraries", ""]
        lines.extend("- " + item["dll"] + " (" + str(len(item["symbols"])) + " symbols)"
                     for item in pe["imports"])
    lines += ["", "## Heuristic indicators", "",
              json.dumps(report["indicators"], indent=2), "",
              "## Extracted strings (capped)", ""]
    lines.extend("- " + value.replace("\n", " ") for value in report["strings"])
    lines += ["", "## Limitations", ""]
    lines.extend("- " + value for value in report["limitations"])
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Authorized sample path; file is never executed")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        fixture_dir = args.output_dir / "_self_test_input"
        fixture_dir.mkdir(parents=True, exist_ok=True)
        fixture = fixture_dir / "synthetic_fixture.bin"
        fixture.write_bytes(b"CADEO FORENSICS SELF TEST\x00This is not an executable.\x00")
        report = analyze(fixture)
        report["sample"]["file_name"] = "synthetic_fixture.bin (generated self-test)"
        json_path, md_path = write_reports(report, args.output_dir)
        fixture.unlink(missing_ok=True)
        fixture_dir.rmdir()
        print("Self-test reports: " + str(json_path) + " and " + str(md_path))
        return 0
    if not args.input:
        parser.error("--input is required unless --self-test is specified")
    try:
        json_path, md_path = write_reports(analyze(args.input), args.output_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print("Analysis failed: " + str(exc), file=sys.stderr)
        return 2
    print("Reports written: " + str(json_path) + " and " + str(md_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
