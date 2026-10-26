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
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import student_crypto as crypto  # noqa: E402


def read_sheet(path: Path) -> list[dict]:
    """Read a credential sheet (.csv or .xlsx) into a list of dicts."""
    import init_students  # noqa: PLC0415  (stdlib-only sheet reader)

    records = init_students.read_credential_sheet(path)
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
        print(f"decrypt_password: no such sheet: {sheet}", file=sys.stderr)
        return 1
    key = Path(args.key).expanduser()
    if not key.is_file():
        print(f"decrypt_password: no such private key: {key}", file=sys.stderr)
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
