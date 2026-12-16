from __future__ import annotations

import math
import re
from fractions import Fraction


def parse_rsa(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for key in ("n", "e", "c", "p", "q", "d"):
        m = re.search(rf"\b{key}\s*=\s*(0x[0-9a-fA-F]+|\d+)", text)
        if m:
            out[key] = int(m.group(1), 0)
    return out


def integer_nth_root(value: int, n: int) -> int | None:
    if value < 0 or n <= 0:
        return None
    if value in (0, 1):
        return value
    lo, hi = 1, 1 << ((value.bit_length() + n - 1) // n + 1)
    while lo <= hi:
        mid = (lo + hi) // 2
        p = pow(mid, n)
        if p == value:
            return mid
        if p < value:
            lo = mid + 1
        else:
            hi = mid - 1
    return None


def _convergents(frac: Fraction) -> list[Fraction]:
    terms: list[int] = []
    n, d = frac.numerator, frac.denominator
    while d:
        terms.append(n // d)
        n, d = d, n % d
    out: list[Fraction] = []
    for i in range(len(terms)):
        num, den = 1, 0
        for term in reversed(terms[: i + 1]):
            num, den = term * num + den, num
        out.append(Fraction(num, den))
    return out


def wiener(n: int, e: int) -> int | None:
    for conv in _convergents(Fraction(e, n)):
        k, d = conv.numerator, conv.denominator
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0 and math.isqrt(disc) ** 2 == disc:
            return d
    return None


def rsa_findings(text: str) -> list[str]:
    vals = parse_rsa(text)
    notes: list[str] = []
    n, e, c = vals.get("n"), vals.get("e"), vals.get("c")
    if n and e and e <= 5:
        notes.append(f"small public exponent e={e}; check unpadded/small-message root attack")
        if c is not None:
            root = integer_nth_root(c, e)
            if root is not None:
                notes.append(f"c is an exact {e}-th power; plaintext integer={root}")
    if n and e:
        d = wiener(n, e)
        if d:
            notes.append(f"Wiener attack recovered private exponent d={d}")
    if n and math.isqrt(n) ** 2 == n:
        notes.append("n is a perfect square (p == q)")
    return notes
