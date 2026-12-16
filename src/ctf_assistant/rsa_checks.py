from __future__ import annotations

import math
import re
from fractions import Fraction


def parse_rsa(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for key in ("n", "e", "c", "p", "q", "d", "e1", "c1", "e2", "c2"):
        m = re.search(rf"\b{key}\s*=\s*(0x[0-9a-fA-F]+|\d+)", text)
        if m:
            out[key] = int(m.group(1), 0)
    if "e1" not in out:
        # Tuple shape: (e1, c1) = (17, 123...) / pairs listed as (17, 123)
        pairs = re.findall(r"\(\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*\)",
                           text)
        if len(pairs) >= 2:
            (e1, c1), (e2, c2) = pairs[0], pairs[1]
            out.update(e1=int(e1, 0), c1=int(c1, 0), e2=int(e2, 0), c2=int(c2, 0))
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


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x, y = _egcd(b, a % b)
    return g, y, x - (a // b) * y


def common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> int | None:
    """Same message, one modulus, two exponents: Bezout recovery.

    a*e1 + b*e2 = gcd(e1, e2)  =>  c1^a * c2^b = m^gcd (mod n), with
    modular inverses for negative coefficients. Exact arithmetic, no
    confidence scoring; the result is verified by re-encryption before
    it is returned. Returns the plaintext integer or None.
    """
    if n <= 1 or e1 <= 1 or e2 <= 1 or e1 == e2:
        return None
    g, a, b = _egcd(e1, e2)
    try:
        term1 = pow(c1, a, n) if a >= 0 else pow(pow(c1, -1, n), -a, n)
        term2 = pow(c2, b, n) if b >= 0 else pow(pow(c2, -1, n), -b, n)
    except ValueError:
        return None  # ciphertext not invertible mod n (shares a factor)
    m_g = (term1 * term2) % n
    if g == 1:
        m = m_g
    else:
        root = integer_nth_root(m_g, g)
        if root is None:
            return None
        m = root
    if pow(m, e1, n) == c1 % n and pow(m, e2, n) == c2 % n:
        return m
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
                raw = root.to_bytes((root.bit_length() + 7) // 8, "big")
                notes.append(f"c is an exact {e}-th power; plaintext integer={root} "
                             f"plaintext={raw.decode(errors='replace')!r}")
    if n and e:
        recovered = wiener(n, e)
        d = recovered or vals.get("d")
        if d:
            notes.append(f"Wiener attack recovered private exponent d={d}"
                         if recovered else f"private exponent d={d} given")
            if c is not None:
                m = pow(c, d, n)
                if pow(m, e, n) == c % n:
                    raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
                    notes.append("Wiener d applied to c, verified by "
                                 f"re-encryption; plaintext="
                                 f"{raw.decode(errors='replace')!r}")
                else:
                    notes.append("recovered d does not verify against c "
                                 "(padding or mismatched parameters)")
    if n and math.isqrt(n) ** 2 == n:
        notes.append("n is a perfect square (p == q)")
    e1, c1, e2, c2 = vals.get("e1"), vals.get("c1"), vals.get("e2"), vals.get("c2")
    if n and e1 and c1 is not None and e2 and c2 is not None:
        notes.append(f"common-modulus shape: one n, e1={e1}, e2={e2} "
                     "(same message encrypted twice?)")
        cm = common_modulus(n, e1, c1, e2, c2)
        if cm is not None:
            raw = cm.to_bytes((cm.bit_length() + 7) // 8, "big")
            plain = raw.decode(errors="replace")
            notes.append("common-modulus Bezout solve verified by "
                         f"re-encryption; plaintext={plain!r}")
        else:
            notes.append("common-modulus solve did not verify "
                         "(different messages, padding, or non-invertible c)")
    return notes
