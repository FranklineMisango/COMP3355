"""Public-key encryption of student passwords (standard library only).

The lab hands every student a randomly generated password, but the sheet that
carries it is e-mailed around, so it must not contain the password in clear.
Every student submits an RSA public key once; the tutor encrypts that student's
password with it (RSAES-OAEP with SHA-256, RFC 8017 §7.1) and the student
decrypts it locally with the private key that never leaves their machine.

The implementation is deliberately dependency-free: the deployment image has
no third-party Python packages, and `cryptography`/`pycryptodome` are not
guaranteed to be installed. Everything here is `hashlib` + `secrets` +
`pow()`, which is exactly what RSA is.

Supported key encodings (all of them the ones `ssh-keygen`/`openssl` produce):

* OpenSSH one-line public keys: ``ssh-rsa AAAAB3Nza... comment``
* PEM ``PUBLIC KEY`` (SubjectPublicKeyInfo / SPKI)
* PEM ``RSA PUBLIC KEY`` (PKCS#1)
* PEM ``RSA PRIVATE KEY`` (PKCS#1) and ``PRIVATE KEY`` (PKCS#8) for decryption

Ed25519 and ECDSA keys cannot be used with RSA-OAEP; a clear error asks the
student for an RSA key instead of silently weakening the scheme.

Tutor side
----------

    python3 tools/student_crypto.py encrypt --key student.pub --password '...'

Student side
------------

    python3 tools/student_crypto.py decrypt --key ~/.ssh/id_rsa --value 'BASE64...'

`tools/init_students.py` and `tools/decrypt_password.py` wrap these two calls
for the real workflow (credential sheet in, password out).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import re
import secrets
import sys
from pathlib import Path

HLEN = hashlib.sha256().digest_size
MIN_RSA_BITS = 2048
PEM_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL
)


class CryptoError(ValueError):
    """A key could not be read, or the scheme refuses to encrypt with it."""


class RsaPublicKey:
    def __init__(self, n: int, e: int):
        self.n = n
        self.e = e

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def bits(self) -> int:
        return self.n.bit_length()


class RsaPrivateKey(RsaPublicKey):
    def __init__(self, n: int, e: int, d: int):
        super().__init__(n, e)
        self.d = d


# ------------------------------------------------------------------ DER/SSH

def _read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise CryptoError("truncated DER value")
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or offset + count > len(data):
            raise CryptoError("invalid DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise CryptoError("truncated DER value")
    return tag, data[offset:offset + length], offset + length


def _der_int(value: bytes) -> int:
    return int.from_bytes(value, "big")


def _der_sequence(value: bytes) -> list[tuple[int, bytes]]:
    items = []
    offset = 0
    while offset < len(value):
        tag, payload, offset = _read_tlv(value, offset)
        items.append((tag, payload))
    return items


def _parse_pkcs1_public(der: bytes) -> RsaPublicKey:
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise CryptoError("not an RSA public key (expected a SEQUENCE)")
    items = _der_sequence(body)
    if len(items) < 2 or items[0][0] != 0x02 or items[1][0] != 0x02:
        raise CryptoError("not an RSA public key")
    return RsaPublicKey(_der_int(items[0][1]), _der_int(items[1][1]))


def _parse_spki(der: bytes) -> RsaPublicKey:
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise CryptoError("not a SubjectPublicKeyInfo structure")
    items = _der_sequence(body)
    if len(items) < 2 or items[-1][0] != 0x03:
        raise CryptoError("not a SubjectPublicKeyInfo structure")
    algorithm = items[0]
    oid = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"  # 1.2.840.113549.1.1.1
    if oid not in algorithm[1]:
        raise CryptoError(
            "this public key is not an RSA key; generate one with "
            "`ssh-keygen -t rsa -b 3072` and send that"
        )
    bit_string = items[-1][1]
    if not bit_string or bit_string[0] != 0:
        raise CryptoError("invalid SubjectPublicKeyInfo bit string")
    return _parse_pkcs1_public(bit_string[1:])


def _parse_pkcs1_private(der: bytes) -> RsaPrivateKey:
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise CryptoError("not an RSA private key")
    items = _der_sequence(body)
    if len(items) < 4 or items[0][0] != 0x02:
        raise CryptoError("not an RSA private key")
    return RsaPrivateKey(
        _der_int(items[1][1]), _der_int(items[2][1]), _der_int(items[3][1])
    )


def _parse_pkcs8_private(der: bytes) -> RsaPrivateKey:
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise CryptoError("not a PKCS#8 private key")
    items = _der_sequence(body)
    if len(items) < 3 or items[-1][0] != 0x04:
        raise CryptoError("not a PKCS#8 private key")
    return _parse_pkcs1_private(items[-1][1])


def _parse_openssh_public(line: str) -> RsaPublicKey:
    parts = line.split()
    if len(parts) < 2:
        raise CryptoError("not an OpenSSH public key")
    kind, payload = parts[0], parts[1]
    if kind != "ssh-rsa":
        raise CryptoError(
            f"'{kind}' keys cannot encrypt a password; send an RSA public key "
            "(`ssh-keygen -t rsa -b 3072 -f id_rsa`) instead"
        )
    try:
        blob = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CryptoError(f"invalid base64 in the OpenSSH key: {exc}") from exc

    def read_field(data: bytes, offset: int) -> tuple[bytes, int]:
        if offset + 4 > len(data):
            raise CryptoError("truncated OpenSSH key")
        size = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
        if offset + size > len(data):
            raise CryptoError("truncated OpenSSH key")
        return data[offset:offset + size], offset + size

    algorithm, offset = read_field(blob, 0)
    if algorithm != b"ssh-rsa":
        raise CryptoError("the OpenSSH blob is not an ssh-rsa key")
    exponent, offset = read_field(blob, offset)
    modulus, offset = read_field(blob, offset)
    return RsaPublicKey(_der_int(modulus.lstrip(b"\x00") or b"\x00"),
                        _der_int(exponent.lstrip(b"\x00") or b"\x00"))


def ssh_public_blob(key: RsaPublicKey) -> bytes:
    """The OpenSSH wire encoding of an RSA public key (for fingerprints)."""
    def field(payload: bytes) -> bytes:
        return len(payload).to_bytes(4, "big") + payload

    def mpint(value: int) -> bytes:
        if value == 0:
            return b"\x00"
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return raw

    return (
        field(b"ssh-rsa")
        + field(mpint(key.e))
        + field(mpint(key.n))
    )


def fingerprint(key: RsaPublicKey) -> str:
    """`ssh-keygen -lf`-compatible fingerprint: SHA256:base64(no padding)."""
    digest = hashlib.sha256(ssh_public_blob(key)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


# ------------------------------------------------------------------ loading

def load_public_key(value: str) -> RsaPublicKey:
    text = (value or "").strip()
    if not text:
        raise CryptoError("empty public key")
    first_line = text.split("\n")[0]
    if re.match(r"^(ssh-|ecdsa-|sk-)", first_line) and "BEGIN" not in first_line:
        key = _parse_openssh_public(text.split("\n")[0])
    else:
        match = PEM_RE.search(text.encode())
        if not match:
            raise CryptoError(
                "the public key is not in a recognised format (OpenSSH "
                "'ssh-rsa AAAA...' or a PEM file)"
            )
        label, body = match.group(1).decode(), match.group(2)
        der = base64.b64decode(re.sub(rb"\s+", b"", body))
        if label == "PUBLIC KEY":
            key = _parse_spki(der)
        elif label == "RSA PUBLIC KEY":
            key = _parse_pkcs1_public(der)
        elif label in ("RSA PRIVATE KEY", "PRIVATE KEY"):
            key = load_private_key(text)
        else:
            raise CryptoError(f"unsupported PEM block: {label}")
    if key.bits < MIN_RSA_BITS:
        raise CryptoError(
            f"the RSA key is only {key.bits} bits; use at least {MIN_RSA_BITS} "
            "(`ssh-keygen -t rsa -b 3072`)"
        )
    return key


def load_private_key(value: str) -> RsaPrivateKey:
    text = (value or "").strip()
    match = PEM_RE.search(text.encode())
    if not match:
        raise CryptoError(
            "the private key must be an unencrypted PEM file "
            "(`ssh-keygen -p -m PEM -f id_rsa` converts an OpenSSH key)"
        )
    label, body = match.group(1).decode(), match.group(2)
    if label == "ENCRYPTED PRIVATE KEY":
        raise CryptoError(
            "the private key is passphrase-protected; decrypt it first "
            "(`openssl pkey -in key.pem -out plain.pem`)"
        )
    der = base64.b64decode(re.sub(rb"\s+", b"", body))
    if label == "RSA PRIVATE KEY":
        key = _parse_pkcs1_private(der)
    elif label == "PRIVATE KEY":
        key = _parse_pkcs8_private(der)
    elif label == "PUBLIC KEY":
        raise CryptoError("that is a public key, not a private key")
    else:
        raise CryptoError(f"unsupported PEM block: {label}")
    return key


# -------------------------------------------------------------------- OAEP

def _mgf1(seed: bytes, length: int) -> bytes:
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return output[:length]


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def encrypt(key: RsaPublicKey, message: bytes, label: bytes = b"") -> bytes:
    """RSAES-OAEP(SHA-256) encryption (RFC 8017 §7.1.1)."""
    k = key.size_bytes
    if len(message) > k - 2 * HLEN - 2:
        raise CryptoError(
            f"the message is too long for this key ({len(message)} > "
            f"{k - 2 * HLEN - 2} bytes); use a bigger key"
        )
    label_hash = hashlib.sha256(label).digest()
    padding = b"\x00" * (k - len(message) - 2 * HLEN - 2)
    data_block = label_hash + padding + b"\x01" + message
    seed = secrets.token_bytes(HLEN)
    masked_block = _xor(data_block, _mgf1(seed, k - HLEN - 1))
    masked_seed = _xor(seed, _mgf1(masked_block, HLEN))
    encoded = b"\x00" + masked_seed + masked_block
    cipher = pow(int.from_bytes(encoded, "big"), key.e, key.n)
    return cipher.to_bytes(k, "big")


def decrypt(key: RsaPrivateKey, ciphertext: bytes, label: bytes = b"") -> bytes:
    """RSAES-OAEP(SHA-256) decryption (RFC 8017 §7.1.2)."""
    k = key.size_bytes
    if len(ciphertext) != k:
        raise CryptoError(
            f"the encrypted value is {len(ciphertext)} bytes but the key "
            f"expects {k}; is this row for a different key?"
        )
    encoded = pow(int.from_bytes(ciphertext, "big"), key.d, key.n).to_bytes(k, "big")
    if encoded[0] != 0:
        raise CryptoError("decryption failed (leading byte is not zero)")
    masked_seed = encoded[1:1 + HLEN]
    masked_block = encoded[1 + HLEN:]
    seed = _xor(masked_seed, _mgf1(masked_block, HLEN))
    data_block = _xor(masked_block, _mgf1(seed, k - HLEN - 1))
    label_hash = hashlib.sha256(label).digest()
    if data_block[:HLEN] != label_hash:
        raise CryptoError("decryption failed (wrong key, or the row was altered)")
    rest = data_block[HLEN:]
    try:
        separator = rest.index(b"\x01")
    except ValueError as exc:
        raise CryptoError("decryption failed (malformed padding)") from exc
    if any(byte != 0 for byte in rest[:separator]):
        raise CryptoError("decryption failed (malformed padding)")
    return rest[separator + 1:]


# ------------------------------------------------------------- convenience

def encrypt_password(public_key: str, password: str) -> str:
    """Encrypt a password for one student and return base64 for the sheet."""
    key = load_public_key(public_key)
    return base64.b64encode(encrypt(key, password.encode("utf-8"))).decode()


def decrypt_password(private_key: str, value: str) -> str:
    """Decrypt one base64 value from the credential sheet."""
    key = load_private_key(private_key)
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", value), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CryptoError(f"the encrypted value is not valid base64: {exc}") from exc
    return decrypt(key, raw).decode("utf-8")


def key_text(value: str) -> str:
    """Accept either a key file or the key itself on the command line.

    The examples in this module's docstring pass a *path*
    (`--key ~/.ssh/id_rsa`), while callers that embed the tool pass the key
    text (`--key "$(cat student.pub)"`). Both work: an argument that names an
    existing file is read, anything else is taken as the key.
    """
    if "BEGIN" in value:
        return value
    try:
        candidate = Path(value).expanduser()
        if candidate.is_file():
            return candidate.read_text()
    except OSError:
        pass
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    encrypt_parser = sub.add_parser("encrypt", help="encrypt a password for a student")
    encrypt_parser.add_argument("--key", required=True, help="the student's public key")
    encrypt_parser.add_argument("--password", help="the password (read from stdin if omitted)")

    decrypt_parser = sub.add_parser("decrypt", help="decrypt a sheet value")
    decrypt_parser.add_argument("--key", required=True, help="your private key (PEM)")
    decrypt_parser.add_argument("--value", help="the base64 value (read from stdin if omitted)")

    fingerprint_parser = sub.add_parser("fingerprint", help="show a public key fingerprint")
    fingerprint_parser.add_argument("--key", required=True, help="a public key")

    args = parser.parse_args(argv)
    try:
        if args.command == "encrypt":
            password = args.password or sys.stdin.read().rstrip("\n")
            print(encrypt_password(key_text(args.key), password))
            return 0
        if args.command == "decrypt":
            value = args.value or sys.stdin.read().strip()
            print(decrypt_password(key_text(args.key), value))
            return 0
        key = load_public_key(key_text(args.key))
        print(fingerprint(key))
        return 0
    except CryptoError as exc:
        print(f"student_crypto: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
