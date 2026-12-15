#!/usr/bin/env python3
"""Generate the SQL install scripts for the legacy extension versions.

`pgcrypto--2.0.sql` is produced by pgrx from `#[pg_extern]`; the final
catalogue is then reshaped to contrib's exact signatures by the
`contrib_catalog_parity` block in `src/lib.rs`.  Versions 1.3 and 1.4 have the
same catalogue as 2.0, except that 1.4 added `fips_mode()` and 1.3 predates it,
so the legacy scripts are derived from that same block instead of duplicating
it by hand.

The `legacy_sql_is_up_to_date` test re-runs this generator in memory and fails
when the checked-in files have drifted; run this script to refresh them.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIB_RS = ROOT / "src" / "lib.rs"
SQL_DIR = ROOT / "sql"

HEADER = """/* {name} */

-- complain if script is sourced in psql, rather than via {comment}
\\echo Use "{command}" to load this file. \\quit
"""

BLOCK = re.compile(
    r'extension_sql!\(\s*r#"(.*?)"#,\s*name = "contrib_catalog_parity"',
    re.DOTALL,
)
FUNCTION = re.compile(r"^CREATE (?:OR REPLACE )?FUNCTION\b.*?;", re.DOTALL | re.MULTILINE)


def catalogue() -> list[str]:
    """The contrib-shaped CREATE FUNCTION statements from `src/lib.rs`."""
    match = BLOCK.search(LIB_RS.read_text())
    if match is None:
        raise SystemExit("gen-legacy-sql: contrib_catalog_parity block not found")

    statements = []
    for statement in FUNCTION.findall(match.group(1)):
        # `CREATE OR REPLACE` is only needed in 2.0, where pgrx has already
        # created the function; a fresh install uses plain `CREATE`, like
        # contrib's script.
        statements.append(re.sub(r"^CREATE OR REPLACE FUNCTION", "CREATE FUNCTION", statement))
    return statements


def install_script(version: str, statements: list[str]) -> str:
    name = f"pgcrypto--{version}.sql"
    body = HEADER.format(
        name=name,
        comment="CREATE EXTENSION",
        command="CREATE EXTENSION pgcrypto",
    )
    return body + "\n" + "\n\n".join(statements) + "\n"


def upgrade_script(old: str, new: str, statements: list[str], note: str) -> str:
    name = f"pgcrypto--{old}--{new}.sql"
    body = HEADER.format(
        name=name,
        comment="ALTER EXTENSION",
        command=f"ALTER EXTENSION pgcrypto UPDATE TO '{new}'",
    )
    body += "\n" + note
    if statements:
        body += "\n" + "\n\n".join(statements) + "\n"
    return body


def generate() -> dict[str, str]:
    statements = catalogue()
    fips = [s for s in statements if s.startswith("CREATE FUNCTION fips_mode()")]
    if len(fips) != 1:
        raise SystemExit("gen-legacy-sql: expected exactly one fips_mode() definition")
    without_fips = [s for s in statements if s not in fips]

    fips_note = """-- Version 1.4 only adds fips_mode(), mirroring contrib's 1.3--1.4 script.
"""
    upgrade_14 = fips_note + "\n" + fips[0] + "\n"

    upgrade_20 = """-- Version 2.0 is the Rust implementation.  Its SQL catalogue is identical to
-- contrib 1.4's, so upgrading only records the version change: the additional
-- curves and algorithms are selected at run time, not through new SQL
-- functions.
"""

    return {
        "pgcrypto--1.3.sql": install_script("1.3", without_fips),
        "pgcrypto--1.4.sql": install_script("1.4", statements),
        "pgcrypto--1.3--1.4.sql": upgrade_script("1.3", "1.4", [], upgrade_14),
        "pgcrypto--1.4--2.0.sql": upgrade_script("1.4", "2.0", [], upgrade_20),
    }


def main() -> int:
    SQL_DIR.mkdir(exist_ok=True)
    written = generate()
    for name, content in written.items():
        (SQL_DIR / name).write_text(content)
        print(f"wrote sql/{name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
