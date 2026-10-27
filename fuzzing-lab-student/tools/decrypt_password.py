#!/usr/bin/env python3
"""Recover your lab password from the credential sheet.

The tutor never sees the password that matters: the sheet distributed to the
class contains, for each student, the password encrypted with *that student's*
public key. Only the matching private key can open it — the one that never
left your machine.

    # one row (your account), from the sheet the course handed out
    python3 tools/decrypt_password.py --key ~/.ssh/id_rsa_lab \\
        --sheet passwords.csv --user u3622490

    # every row you can open (the tutor's copy is fuzzing-lab-credentials.xlsx)
    python3 tools/decrypt_password.py --key ~/.ssh/id_rsa_lab --sheet fuzzing-lab-credentials.xlsx

Your private key must be an unencrypted PEM file:

    ssh-keygen -p -m PEM -f ~/.ssh/id_rsa_lab          # convert in place
    openssl pkey -in encrypted.pem -out plain.pem      # drop a passphrase

Only the standard library is used, so the script runs anywhere Python 3.9+
does. Nothing is sent anywhere: the password is printed on your terminal.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import student_crypto as crypto  # noqa: E402

XML_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
OFFICE_REL_NS = ("{http://schemas.openxmlformats.org/officeDocument/2006/"
                 "relationships}")


def _header_key(name: str) -> str:
    """``"Encrypted Password"`` -> ``"encrypted_password"``."""
    return re.sub(r"[^a-z0-9]+", "_", (name or "").strip().lower()).strip("_")


def _column_index(reference: str) -> int:
    """``"C7"`` -> ``2`` (zero-based column index)."""
    index = 0
    for char in reference:
        if not char.isalpha():
            break
        index = index * 26 + (ord(char.upper()) - ord("A") + 1)
    return max(index - 1, 0)


def _records(rows: list[list[str]]) -> list[dict]:
    """Turn the first non-empty row into headers and the rest into dicts."""
    rows = [row for row in rows if any(cell.strip() for cell in row)]
    if not rows:
        return []
    keys = [_header_key(cell) for cell in rows[0]]
    records = []
    for row in rows[1:]:
        record = {key: value.strip() for key, value in zip(keys, row) if key}
        if any(record.values()):
            records.append(record)
    return records


def _read_csv(path: Path) -> list[list[str]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        return [row for row in csv.reader(handle)]


def _shared_strings(archive: zipfile.ZipFile) -> list[str]:
    try:
        data = archive.read("xl/sharedStrings.xml")
    except KeyError:
        return []
    return ["".join(node.itertext())
            for node in ET.fromstring(data).iter(f"{XML_NS}si")]


def _first_sheet(archive: zipfile.ZipFile) -> str:
    """Path of the first worksheet, resolved through workbook.xml."""
    try:
        workbook = ET.fromstring(archive.read("xl/workbook.xml"))
        sheet = workbook.find(f"{XML_NS}sheets/{XML_NS}sheet")
        rel_id = sheet.get(f"{OFFICE_REL_NS}id")
        rels = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        for rel in rels.iter(f"{REL_NS}Relationship"):
            if rel.get("Id") == rel_id:
                target = rel.get("Target", "").lstrip("/")
                return target if target.startswith("xl/") else f"xl/{target}"
    except (KeyError, AttributeError, ET.ParseError):
        pass
    candidates = sorted(name for name in archive.namelist()
                        if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name))
    if not candidates:
        raise ValueError("the workbook contains no worksheet")
    return candidates[0]


def _read_xlsx(path: Path) -> list[list[str]]:
    with zipfile.ZipFile(path) as archive:
        shared = _shared_strings(archive)
        root = ET.fromstring(archive.read(_first_sheet(archive)))

    rows: list[list[str]] = []
    for row in root.iter(f"{XML_NS}row"):
        cells: list[str] = []
        for cell in row.iter(f"{XML_NS}c"):
            column = _column_index(cell.get("r", ""))
            kind = cell.get("t")
            value = ""
            if kind == "inlineStr":
                value = "".join(cell.itertext())
            else:
                node = cell.find(f"{XML_NS}v")
                if node is not None and node.text is not None:
                    value = node.text
                    if kind == "s":
                        value = shared[int(value)]
            while len(cells) < column:
                cells.append("")
            cells.append(value.strip())
        rows.append(cells)
    return rows


def read_credential_sheet(path: Path) -> list[dict]:
    """Read a credential sheet (.csv or .xlsx) into a list of dicts."""
    suffix = path.suffix.lower()
    if suffix == ".csv":
        rows = _read_csv(path)
    elif suffix == ".xlsx":
        rows = _read_xlsx(path)
    else:
        raise ValueError(f"{path}: expected a .csv or .xlsx sheet")
    return _records(rows)


def read_sheet(path: Path) -> list[dict]:
    """Read a credential sheet (.csv or .xlsx) into a list of dicts."""
    records = read_credential_sheet(path)
    if not records:
        raise ValueError(f"{path}: the sheet is empty")
    return records


def find_value(record: dict) -> str:
    for key in ("encrypted_password", "encrypted", "password_encrypted"):
        if record.get(key):
            return record[key]
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--key", required=True, help="your private key (unencrypted PEM)")
    parser.add_argument("--sheet", required=True, help="the credential sheet (.xlsx or .csv)")
    parser.add_argument("--user", help="only this username (default: every row)")
    args = parser.parse_args()

    sheet = Path(args.sheet).expanduser()
    if not sheet.is_file():
        print(f"decrypt_password: no such sheet: {sheet.resolve()}"
              f" (run from the directory that holds it)", file=sys.stderr)
        return 1
    key = Path(args.key).expanduser()
    if not key.is_file():
        print(f"decrypt_password: no such private key: {key.resolve()}",
              file=sys.stderr)
        return 1
    try:
        private_key = key.read_text()
    except OSError as exc:
        print(f"decrypt_password: cannot read {key}: {exc}", file=sys.stderr)
        return 1

    try:
        records = read_sheet(sheet)
    except Exception as exc:  # a broken sheet is the most likely failure
        print(f"decrypt_password: {exc}", file=sys.stderr)
        return 1
    if args.user:
        wanted = args.user.strip().lower()
        records = [
            record for record in records
            if (record.get("username") or "").strip().lower() == wanted
        ]
        if not records:
            print(f"decrypt_password: no row for {args.user!r} in {sheet.name}",
                  file=sys.stderr)
            return 1

    failures = 0
    for record in records:
        username = (record.get("username") or "?").strip()
        plain = (record.get("password") or "").strip()
        value = find_value(record)
        if not value:
            if plain:
                print(f"{username}: {plain}  (this account has no public key; "
                      f"the password is not encrypted)")
                continue
            print(f"{username}: no encrypted password in this sheet", file=sys.stderr)
            failures += 1
            continue
        try:
            password = crypto.decrypt_password(private_key, value)
        except crypto.CryptoError as exc:
            print(f"{username}: {exc}", file=sys.stderr)
            failures += 1
            continue
        print(f"{username}: {password}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
