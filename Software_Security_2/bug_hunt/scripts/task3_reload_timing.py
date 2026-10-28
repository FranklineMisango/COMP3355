#!/usr/bin/env python3
"""Task 3 (bug 2) - measure the check-then-use window in reload().

reload() verifies profile.dat, prints "Signature OK", then calls
usleep(300000) before reopening the file to apply it.  Everything between the
two opens is attacker time.

    cd Software_Security_2/assignment/task3_secure_casino
    python3 ../../bug_hunt/scripts/task3_reload_timing.py
"""
import time

from pwn import context, process

context.log_level = "error"


def main() -> int:
    p = process("./casino")
    try:
        p.sendlineafter(b"Your gambler name: ", b"tester")
        p.sendlineafter(b"> ", b"5")

        t0 = time.time()
        p.recvuntil(b"Signature OK", timeout=5)
        t_check = time.time() - t0
        p.recvuntil(b"Profile applied: ", timeout=5)
        t_apply = time.time() - t0
        p.recvline()

        print(f"[+] verified and printed 'Signature OK' after {t_check:.3f}s")
        print(f"[+] applied the file contents after            {t_apply:.3f}s")
        print(f"[+] race window                                {t_apply - t_check:.3f}s"
              f"   (usleep(300000) in reload())")
        print("[*] any write to profile.dat inside that window is consumed unverified")

        p.sendlineafter(b"> ", b"0")
    finally:
        p.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
