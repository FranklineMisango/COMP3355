#!/usr/bin/env python3
"""Task 3 (bug 2, control experiment) - a forged profile written *before* reload()
is rejected, which proves the check itself is sound and only the window is not.

    cd Software_Security_2/assignment/task3_secure_casino
    python3 ../../bug_hunt/scripts/task3_invalid_sig.py
"""
from pathlib import Path

from pwn import context, process

context.log_level = "error"

FORGED = b"K=1 B=999999999 N=hacker\nSIG=0000000000000000\n"


def main() -> int:
    prof = Path("profile.dat")
    original = prof.read_bytes() if prof.exists() else None

    p = process("./casino")
    try:
        p.sendlineafter(b"Your gambler name: ", b"tester")

        # Read the genuine signature the program just wrote (nonce is per-process).
        p.sendlineafter(b"> ", b"4")
        p.recvuntil(b"SIG=")
        real_sig = p.recvline().strip().decode()
        p.recvuntil(b"> ")

        # Forge the record while no reload() is in flight.
        prof.write_bytes(FORGED)
        p.sendline(b"5")
        out = p.recvuntil(b"> ", timeout=5).decode(errors="replace")
        print(f"[*] genuine signature : SIG={real_sig}")
        print("[*] wrote          : K=1 B=999999999 + SIG=0000000000000000")
        for line in out.splitlines():
            line = line.strip()
            if any(k in line for k in ("Signature", "Invalid", "Profile applied")):
                print(f"[*] reload said    : {line}")

        p.sendline(b"0")
    finally:
        p.close()
        if original is not None:
            prof.write_bytes(original)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
