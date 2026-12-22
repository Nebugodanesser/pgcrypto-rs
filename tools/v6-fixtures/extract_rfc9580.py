#!/usr/bin/env python3
"""Extract the RFC 9580 Appendix A OpenPGP armor blocks as test vectors.

Usage:
    python3 tools/v6-fixtures/extract_rfc9580.py /path/to/rfc9580.txt tests/v6/rfc9580

The RFC text is available from <https://www.rfc-editor.org/rfc/rfc9580.txt>.
Appendix A.3-A.12 contain fixed, published test vectors; this script only
removes the RFC's three-space indentation and the per-section prose so the
armor blocks can be consumed verbatim by tests.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

SECTIONS = [
    ("A.3.", "rfc9580-a3-v6-cert.asc"),
    ("A.4.", "rfc9580-a4-v6-secret.asc"),
    ("A.5.", "rfc9580-a5-v6-secret-locked.asc"),
    ("A.6.", "rfc9580-a6-cleartext-signed.asc"),
    ("A.7.", "rfc9580-a7-inline-signed.asc"),
    ("A.8.", "rfc9580-a8-x25519-ocb.asc"),
    ("A.9.", "rfc9580-a9-eax.asc"),
    ("A.10.", "rfc9580-a10-ocb.asc"),
    ("A.11.", "rfc9580-a11-gcm.asc"),
    ("A.12.1.", "rfc9580-a12-argon2-aes128.asc"),
    ("A.12.2.", "rfc9580-a12-argon2-aes192.asc"),
    ("A.12.3.", "rfc9580-a12-argon2-aes256.asc"),
]

BEGIN_RE = re.compile(r"^   -----BEGIN PGP ([A-Z ]+)-----$")
END_RE = re.compile(r"^   -----END PGP [A-Z ]+-----$")
HEADING_RE = re.compile(r"^(A\.\d+(?:\.\d+)?\.)  ")


def section_map(lines: list[str]) -> dict[str, tuple[int, int]]:
    headings = []
    for index, line in enumerate(lines):
        match = HEADING_RE.match(line)
        if match:
            headings.append((match.group(1), index))
    result = {}
    for pos, (number, start) in enumerate(headings):
        depth = number.count(".")
        end = len(lines)
        for next_number, next_start in headings[pos + 1 :]:
            if next_number.count(".") <= depth:
                end = next_start
                break
        result[number] = (start, end)
    return result


def extract(lines: list[str], start: int, end: int) -> str:
    block: list[str] = []
    begin_seen = False
    for line in lines[start:end]:
        if not begin_seen:
            if BEGIN_RE.match(line):
                begin_seen = True
                block.append(line[3:])
            continue
        if END_RE.match(line):
            block.append(line[3:])
            return "\n".join(block) + "\n"
        if line == "":
            block.append("")
        elif line.startswith("   "):
            block.append(line[3:])
        else:
            raise ValueError(f"unexpected unindented armor line: {line!r}")
    raise ValueError("unterminated armor block")


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    source = Path(sys.argv[1])
    output = Path(sys.argv[2])
    lines = source.read_text(encoding="utf-8").splitlines()
    sections = section_map(lines)
    output.mkdir(parents=True, exist_ok=True)

    for number, name in SECTIONS:
        if number not in sections:
            print(f"missing section {number}", file=sys.stderr)
            return 1
        start, end = sections[number]
        armor = extract(lines, start, end)
        (output / name).write_text(armor, encoding="utf-8")
        print(f"{name}: {len(armor)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
