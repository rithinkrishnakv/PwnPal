from __future__ import annotations

import math
import re
from fractions import Fraction

# Fuzzy RSA parameter parsing (V7): challenge authors label the same
# values modulus_n / exponent_a / ciphertext_b / pub_exp / enc_msg / ...
# Enumerating synonyms just moves the miss to the next author's naming
# convention, so keys are scored by substring and disambiguated by value
# shape: n is the largest integer, e is small, c is large but below n.
_ASSIGN_RE = re.compile(
    r"""["']?([A-Za-z_][A-Za-z0-9_\- ]{0,40}?)["']?\s*[:=]\s*"""
    r"""["']?(0x[0-9a-fA-F]+|\d+)["']?""")

_SUFFIX_RE = re.compile(
    r"(?:^|[ _\-])(a|b|1|2|first|second|alice|bob|one|two)$")


def _key_suffix(key: str) -> str:
    m = _SUFFIX_RE.search(key)
    if not m:
        m = re.search(r"([12])$", key)
    if not m:
        return ""
    return {"a": "1", "first": "1", "alice": "1", "one": "1",
            "b": "2", "second": "2", "bob": "2", "two": "2"}.get(m.group(1),
                                                                 m.group(1))


def _role_scores(key: str) -> dict[str, int]:
    """Token scores per RSA role for a normalised key name.

    Token-based, not raw substring: "mode"/"model" must not score as
    modulus, "expected" not as exponent, "encoding" not as ciphertext.
    """
    k = key.lower().strip()
    compact = re.sub(r"[ _\-]", "", k)
    tokens = [t for t in re.split(r"[ _\-]+", k) if t]
    scores = {"n": 0, "e": 0, "c": 0, "p": 0, "q": 0, "d": 0}
    if "modulus" in tokens or compact in ("n", "rsan", "modn", "modulusn"):
        scores["n"] = 100
    elif "mod" in tokens or k in ("n",) or k.endswith(("_n", " n", "-n")):
        scores["n"] = 90
    if "exponent" in tokens or compact in ("e", "pubexp", "publicexponent"):
        scores["e"] = 100
    elif "exp" in tokens or re.fullmatch(r"e[12ab]?", compact):
        scores["e"] = 90
    if "ciphertext" in tokens or "cipher" in tokens or "encrypted" in tokens \
            or compact in ("c", "ct", "encmsg"):
        scores["c"] = 100
    elif "enc" in tokens or re.fullmatch(r"c[12ab]?", compact) \
            or k.endswith(("_c", " c")):
        scores["c"] = 90
    if "prime" in tokens or compact in ("p", "q"):
        scores["p" if compact != "q" else "q"] = 80
    if "private" in tokens or compact == "d":
        scores["d"] = 90
    return scores


def parse_rsa(text: str) -> dict[str, int]:
    """Extract RSA parameters under any plausible labelling.

    Canonical n/e/c/e1/c1/... first, then fuzzy key matching scored by
    substring (mod/n, exp/e, cipher/c) and disambiguated by value shape
    (n largest, e small, c large and below n), pairing exponent/
    ciphertext by suffix (a/b, 1/2, first/second) or order. Tuple pairs
    (e, c) still work. Returns canonical keys only.
    """
    out: dict[str, int] = {}
    for key in ("n", "e", "c", "p", "q", "d", "e1", "c1", "e2", "c2"):
        m = re.search(rf"\b{key}\s*=\s*(0x[0-9a-fA-F]+|\d+)", text)
        if m:
            out[key] = int(m.group(1), 0)
    assignments: list[tuple[str, int, int]] = []  # key, value, order
    for order, m in enumerate(_ASSIGN_RE.finditer(text)):
        key = m.group(1).strip().lower()
        try:
            value = int(m.group(2), 0)
        except ValueError:
            continue
        assignments.append((key, value, order))
    if assignments:
        scored = [(key, value, order, _role_scores(key))
                  for key, value, order in assignments]
        # Modulus: best key score, then largest value. Value shape must
        # agree — a modulus is never the small number in the set.
        if "n" not in out:
            cands = [(sc["n"], value.bit_length(), -order, value)
                     for _k, value, order, sc in scored
                     if sc["n"] >= 80 and value.bit_length() >= 64]
            if cands:
                out["n"] = max(cands)[3]
        n_val = out.get("n")
        exponents: list[tuple[str, int, int]] = []   # suffix, value, order
        ciphertexts: list[tuple[str, int, int]] = []
        for key, value, order, sc in scored:
            suffix = _key_suffix(key)
            # e is small (3..2^32, odd); a big "exponent" is a mislabel
            # or the modulus/ciphertext wearing the wrong name.
            if sc["e"] >= 80 and 3 <= value < 2**32 and value % 2 == 1:
                exponents.append((suffix, value, order))
            if sc["c"] >= 70 and value.bit_length() >= 32 \
                    and (n_val is None or value < n_val):
                ciphertexts.append((suffix, value, order))
            if sc["d"] >= 90 and "d" not in out and value.bit_length() >= 32:
                out["d"] = value
        exponents.sort(key=lambda t: t[2])
        ciphertexts.sort(key=lambda t: t[2])
        # Pair by suffix where both sides carry one; leftovers pair in
        # order of appearance.
        pairs: list[tuple[int, int]] = []
        used_c: set[int] = set()
        for suffix, e_val, _o in exponents:
            match = next((i for i, (cs, _cv, _co) in enumerate(ciphertexts)
                          if i not in used_c and suffix and cs == suffix), None)
            if match is None:
                match = next((i for i in range(len(ciphertexts))
                              if i not in used_c), None)
            if match is not None:
                used_c.add(match)
                pairs.append((e_val, ciphertexts[match][1]))
        if len(pairs) >= 2 and "e1" not in out:
            out.update(e1=pairs[0][0], c1=pairs[0][1],
                       e2=pairs[1][0], c2=pairs[1][1])
        if pairs and "e" not in out:
            out["e"] = pairs[0][0]
        if pairs and "c" not in out:
            out["c"] = pairs[0][1]
        # Lone ciphertext with no exponent pairing (small-e / Wiener
        # shapes label c alone).
        if "c" not in out and ciphertexts:
            out["c"] = ciphertexts[0][1]
        if "e" not in out and exponents:
            out["e"] = exponents[0][1]
    if "e1" not in out:
        # Tuple shape: (e1, c1) = (17, 123...) / pairs listed as (17, 123)
        tuple_pairs = re.findall(
            r"\(\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*\)", text)
        if len(tuple_pairs) >= 2:
            (e1, c1), (e2, c2) = tuple_pairs[0], tuple_pairs[1]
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
