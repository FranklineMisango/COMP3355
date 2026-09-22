"""Task 2 - Wiener's Attack  (20 points: 4 + 4 + 12)

GOAL: your RSA key has a 1024-bit modulus N but a deliberately small private
exponent d (d < N^(1/4)/3).  Recover d from the public key (e, N) with a
continued-fraction attack and decrypt your flag
(it looks like CRYPTO{w1ener_<your student number>}).

Your RSA key has a 1024-bit modulus N = p*q but the private exponent d is
small (d < N^(1/4)/3), so (N, e) leaks d through the continued fraction
expansion of e/N.

  continued_fraction(p, q) -> [a0, a1, a2, ...]   4 points
  convergents(cf)          -> [(h0, k0), ...]     4 points
  wiener_attack(e, N)      -> d                   12 points

`convergents` returns *all* convergents of the expansion, in order, as
(numerator, denominator) tuples, using
    h_{-1} = 1, h_{-2} = 0,   k_{-1} = 0, k_{-2} = 1,
    h_i = a_i * h_{i-1} + h_{i-2},   k_i = a_i * k_{i-1} + k_{i-2}.

Read `inputs_task2.json` for your data:
    {"N": <int>, "e": <int>, "c": <int>}   # c is your encrypted flag

Do not use any third-party module.  Run `python3 test.py` to check yourself.
"""


def continued_fraction(p, q):
    """Return the continued fraction expansion of p/q as a list of integers."""
    cf = []
    while q != 0:
        a = p // q
        cf.append(a)
        p, q = q, p - a * q
    return cf


def convergents(cf):
    """Return the list of convergents (numerator, denominator) of cf."""
    conv = []
    h1, h2 = 1, 0   # h_{i-1}, h_{i-2}
    k1, k2 = 0, 1   # k_{i-1}, k_{i-2}
    for a in cf:
        h = a * h1 + h2
        k = a * k1 + k2
        conv.append((h, k))
        h2, h1 = h1, h
        k2, k1 = k1, k
    return conv


def _isqrt(n):
    """Integer square root of n (floor) using Newton's method."""
    if n < 0:
        raise ValueError
    if n == 0:
        return 0
    x = n
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + n // x) // 2
    return x


def wiener_attack(e, N):
    """Return the small private exponent d of the RSA key (e, N)."""
    cf = continued_fraction(e, N)
    for k, d in convergents(cf):
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # Solve x^2 - (N - phi + 1)*x + N = 0 for p, q
        S = N - phi + 1          # p + q
        Delta = S * S - 4 * N    # (p - q)^2
        # Check if Delta is a perfect square
        r = _isqrt(Delta)
        if r * r != Delta:
            continue
        if (S + r) % 2 != 0:
            continue
        p = (S + r) // 2
        q = (S - r) // 2
        if p > 1 and q > 1 and p * q == N:
            return d
    return 0


def get_student_number():
    # TODO: Fill your student number here
    return "3036050867"
