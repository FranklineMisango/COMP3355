#!/usr/bin/env python3
"""Decrypt your Web Security initial password locally with your Assignment 1 RSA private key."""
from __future__ import annotations
import argparse
import csv
import sys
from pathlib import Path
import student_crypto as crypto

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--key', help='your RSA private key in unencrypted PEM format (required for encrypted rows)')
    parser.add_argument('--sheet', default='passwords.csv', help='credential CSV file')
    parser.add_argument('--user', required=True, help='your HKU email address or email prefix')
    args = parser.parse_args()
    try:
        with Path(args.sheet).expanduser().open(newline='', encoding='utf-8-sig') as f:
            rows = list(csv.DictReader(f))
        wanted = args.user.strip().lower()
        matches = [r for r in rows if wanted in {r['username'].lower(), r['email'].lower(), r['email'].split('@')[0].lower()}]
        if len(matches) != 1:
            raise ValueError('No unique account found. Use your full HKU email address from passwords.csv.')
        row = matches[0]
        if not row.get('encrypted_password'):
            password = row['email'].split('@', 1)[0]
        else:
            if not args.key:
                raise ValueError('This account has an encrypted password. Supply --key with your Assignment 1 RSA private key.')
            private_key = Path(args.key).expanduser().read_text()
            actual = crypto.fingerprint(crypto.load_private_key(private_key))
            if actual != row['key_fingerprint']:
                raise ValueError('This private key does not match the public key used for your account. Use your Assignment 1 RSA key.')
            password = crypto.decrypt_password(private_key, row['encrypted_password'])
    except (OSError, ValueError, KeyError) as exc:
        print('decrypt_password: ' + str(exc), file=sys.stderr)
        return 1
    print('Username: ' + row['username'])
    print('Initial password: ' + password)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
