#!/usr/bin/env python3
"""Task 3 (bug 1) - which quantities make `total` wrap negative?

shop() computes   int total = item_price[id] * qty;   (32-bit imul)
with Office Supplies at $430000 and qty validated only to 1..65535.

We want the user-visible failure (total > balance) to become a success:
    signed_32(430000 * qty) <= balance(100)

Usage (no binary needed):
    python3 bug_hunt/scripts/task3_find_qty.py
"""
M = 2 ** 32
PRICE = 430000          # Office Supplies
BALANCE = 100           # starting cash
MAXQTY = 65535


def s32(v: int) -> int:
    """Reinterpret the low 32 bits as a signed int."""
    v &= M - 1
    return v - M if v >= M // 2 else v


def main() -> int:
    # The report asks for quantities that leave you with at least $1,000,000
    # (the vault entry fee), so require that as well.
    hits = [q for q in range(1, MAXQTY + 1)
            if s32(PRICE * q) <= BALANCE and BALANCE - s32(PRICE * q) >= 1_000_000]
    print(f"[+] {len(hits)} of {MAXQTY} allowed quantities wrap to a non-positive")
    print(f"[+] total and leave you with >= $1,000,000 (cash = 100 - total)")

    ranges, start, prev = [], hits[0], hits[0]
    for q in hits[1:]:
        if q == prev + 1:
            prev = q
        else:
            ranges.append((start, prev))
            start = prev = q
    ranges.append((start, prev))

    print("\nusable ranges:")
    for a, b in ranges[:6]:
        print(f"  {a:>6}..{b:<6}  e.g. qty={a:<6} total={s32(PRICE * a):>12} "
              f"cash={BALANCE - s32(PRICE * a):>12}")
    if len(ranges) > 6:
        print(f"  ... and {len(ranges) - 6} more")

    print(f"\nfirst quantities: {hits[:8]}")
    print(f"recommended      : {hits[0]} (-> cash ${BALANCE - s32(PRICE * hits[0]):,})")
    print(f"another two      : {hits[0] + 9988}, {hits[0] + 2 * 9988} "
          f"(ranges repeat every 2^32/430000 ~ 9988 quantities)")

    print("\nWhy it works: 430000 * qty is computed modulo 2^32, and the product is")
    print("interpreted as a signed int, so once the true product passes 2^31 the")
    print("comparison `total > g_balance` is false and `g_balance -= total` adds cash.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
