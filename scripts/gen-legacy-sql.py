#!/usr/bin/env python3
"""Generate the SQL install scripts for the legacy extension versions.

The generated base script for the current default version comes from pgrx and
`#[pg_extern]`; the final catalogue is then reshaped to contrib's exact
signatures by the `contrib_catalog_parity` block in `src/lib.rs`.
`sql/pgcrypto--2.0.sql` is the frozen 2.0 base script (37 contrib
functions); its catalogue is the same as 1.4, which added `fips_mode()` over
1.3.  Those legacy scripts are derived from the same block instead of
duplicating it by hand.  The 2.0--2.1 upgrade script adds the extension-only
signing API from the `signing_api` block.

The `sql_scripts_match_the_catalog_parity_block` test fails when a checked-in
script and the Rust definitions drift apart; run this script to refresh the
generated ones.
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
    r'extension_sql!\(\s*r#"(.*?)"#,\s*name = "(?P<name>[^"]+)"',
    re.DOTALL,
)
FUNCTION = re.compile(r"^CREATE (?:OR REPLACE )?FUNCTION\b.*?;", re.DOTALL | re.MULTILINE)


def catalogue() -> list[str]:
    """The contrib-shaped CREATE FUNCTION statements from `src/lib.rs`."""
    lib_rs = LIB_RS.read_text()
    matches = {match.group("name"): match.group(1) for match in BLOCK.finditer(lib_rs)}
    if "contrib_catalog_parity" not in matches:
        raise SystemExit("gen-legacy-sql: contrib_catalog_parity block not found")

    statements = []
    for statement in FUNCTION.findall(matches["contrib_catalog_parity"]):
        # `CREATE OR REPLACE` is only needed in 2.0, where pgrx has already
        # created the function; a fresh install uses plain `CREATE`, like
        # contrib's script.
        statements.append(re.sub(r"^CREATE OR REPLACE FUNCTION", "CREATE FUNCTION", statement))
    return statements


def signing_api() -> list[str]:
    """The CREATE FUNCTION statements of the extension-only 2.1 API."""
    lib_rs = LIB_RS.read_text()
    matches = {match.group("name"): match.group(1) for match in BLOCK.finditer(lib_rs)}
    if "signing_api" not in matches:
        raise SystemExit("gen-legacy-sql: signing_api block not found")
    return FUNCTION.findall(matches["signing_api"])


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

    upgrade_21 = """-- Version 2.1 adds the extension-only OpenPGP signing and verification API.
-- The frozen 2.0 contrib catalogue stays unchanged.
"""
    signing = signing_api()
    if len(signing) != 16:
        raise SystemExit(
            f"gen-legacy-sql: expected 16 signing functions, found {len(signing)}"
        )

    return {
        "pgcrypto--1.3.sql": install_script("1.3", without_fips),
        "pgcrypto--1.4.sql": install_script("1.4", statements),
        "pgcrypto--1.3--1.4.sql": upgrade_script("1.3", "1.4", [], upgrade_14),
        "pgcrypto--1.4--2.0.sql": upgrade_script("1.4", "2.0", [], upgrade_20),
        "pgcrypto--2.0--2.1.sql": upgrade_script("2.0", "2.1", signing, upgrade_21),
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
