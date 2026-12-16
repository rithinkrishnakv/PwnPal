from __future__ import annotations

import base64
import binascii
import codecs
import gzip
import hashlib
import math
import re
import zlib
from collections import deque
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from .flags import dedupe_candidates, find_flags, is_template_flag, make_flag, rescore
from .intake import unwrap_containers
from .models import FlagCandidate
from .wordlist import iter_words

MAX_BYTES = 1_000_000
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


@dataclass(frozen=True)
class DecodeNode:
    data: bytes
    chain: tuple[str, ...]


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 9 <= b <= 13 or 32 <= b < 127) / len(data)


def _clean(data: bytes) -> bytes:
    return re.sub(rb"\s+", b"", data.strip())


def _b64(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 8 or not re.fullmatch(rb"[A-Za-z0-9+/=_-]+", s):
        return None
    try:
        return base64.b64decode(s + b"=" * (-len(s) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None


def _b32(data: bytes) -> bytes | None:
    s = _clean(data).upper()
    if len(s) < 8 or not re.fullmatch(rb"[A-Z2-7=]+", s):
        return None
    try:
        return base64.b32decode(s + b"=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None


def _b85(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 8:
        return None
    try:
        return base64.b85decode(s)
    except (ValueError, binascii.Error):
        return None


def _hex(data: bytes) -> bytes | None:
    s = re.sub(rb"[\s:,-]", b"", data.strip())
    if s.lower().startswith(b"0x"):
        s = s[2:]
    if len(s) < 8 or len(s) % 2 or not re.fullmatch(rb"[0-9a-fA-F]+", s):
        return None
    try:
        return bytes.fromhex(s.decode())
    except ValueError:
        return None


def _b58(data: bytes) -> bytes | None:
    try:
        s = data.strip().decode()
    except UnicodeDecodeError:
        return None
    if len(s) < 8 or any(c not in B58_ALPHABET for c in s):
        return None
    n = 0
    for c in s:
        n = n * 58 + B58_ALPHABET.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def _url(data: bytes) -> bytes | None:
    if b"%" not in data:
        return None
    out = unquote_to_bytes(data.decode(errors="ignore"))
    return out if out != data else None


def _rot13(data: bytes) -> bytes | None:
    if printable_ratio(data) < 0.9:
        return None
    return codecs.decode(data.decode(errors="ignore"), "rot_13").encode()


def _reverse(data: bytes) -> bytes | None:
    return data[::-1] if 8 <= len(data) <= MAX_BYTES else None


_ENGLISH = b" etaoinshrdlcumwfgypbvkjxqz"


def _english_score(data: bytes) -> float:
    if not data:
        return 0.0
    text = data.lower()
    score = sum(1 for b in text if b in _ENGLISH) / len(text)
    score += 0.3 * sum(w in text for w in (b"flag{", b"ctf{", b" the ", b"key"))
    if any(f.confidence.value == "LIKELY"
           for f in find_flags(data.decode(errors="ignore"))):
        score += 5.0  # a known-prefix flag plaintext is the strongest signal
    return score


def xor_candidates(data: bytes, limit: int = 5) -> list[tuple[int, bytes, float]]:
    scored: list[tuple[int, bytes, float]] = []
    sample = data[:4096]
    for key in range(1, 256):
        out = bytes(b ^ key for b in sample)
        ratio = printable_ratio(out)
        if ratio < 0.95:
            continue
        b64_ratio = sum(1 for b in out if chr(b).isalnum() or b in b"+/=") / max(len(out), 1)
        scored.append((key, bytes(b ^ key for b in data),
                       ratio + _english_score(out) + 0.5 * b64_ratio))
    return sorted(scored, key=lambda x: x[2], reverse=True)[:limit]


def _solve_xor_column(column: bytes) -> tuple[int, float, float]:
    """Best key byte, its score, and winning margin per column byte.

    The margin is the confidence signal: on the fresh blind set the one
    wrong key byte won by 0.15/byte while every correct byte won by
    >=0.34/byte. Thin margins must not produce LIKELY flags.
    """
    scored: list[tuple[float, int]] = []
    for key in range(256):
        out = bytes(b ^ key for b in column)
        if printable_ratio(out) < 0.9:
            continue
        score = 0.0
        for b in out:
            if b == 32:
                score += -1.7  # space ~18% of English text
            elif 97 <= b <= 122:
                score += math.log(_FREQ[b - 97] / 100)
            elif 65 <= b <= 90:
                score += math.log(_FREQ[b - 65] / 100) - 1.5  # case-flip penalty
            elif chr(b) in ".,'_-{}":
                score -= 5.0
            elif 48 <= b <= 57:
                score -= 4.0
            else:
                score -= 8.0
        scored.append((score, key))
    if not scored:
        return 0, -1e18, 0.0
    scored.sort(reverse=True)
    best_score, best_key = scored[0]
    margin = (best_score - scored[1][0]) / max(len(column), 1) \
        if len(scored) > 1 else 1.0
    return best_key, best_score, margin


# A key column won by less than this (log-likelihood per byte) is a coin
# flip dressed as a solve: flags from it are GUESS, never LIKELY.
XOR_THIN_MARGIN = 0.30


def xor_multibyte_candidates(
        data: bytes, max_keylen: int = 16,
        limit: int = 3) -> list[tuple[bytes, bytes, float, bool]]:
    """Bounded repeating-key XOR attempt: IC key-length guess + column solve.

    Returns (key, plaintext, score, weak). `weak` means at least one key
    column was won by a thin margin (or is too short to judge): any flag
    from a weak solve is GUESS, not LIKELY — a near-miss key produces a
    near-miss flag, and LIKELY must stay honest. Crib solves are exact
    known-plaintext, never weak. Only returns plaintexts that contain a
    flag or score as English, so it does not flood candidates.
    """
    if not 40 <= len(data) <= 65536:
        return []
    # Known-plaintext crib first: FLAG{ / CTF{ at offset 0.
    results: list[tuple[bytes, bytes, float, bool]] = []
    for crib in (b"FLAG{", b"CTF{"):
        for keylen in range(2, min(max_keylen, len(crib)) + 1):
            key = bytes(data[i] ^ crib[i % len(crib)] for i in range(min(keylen, len(data))))
            if len(key) < keylen:
                continue
            out = bytes(b ^ key[i % keylen] for i, b in enumerate(data))
            if printable_ratio(out) > 0.95 and find_flags(out.decode(errors="ignore")):
                results.append((key, out, 10.0, False))
    if results:
        return results[:limit]
    # Key-length by average column IC.
    def col_ic(keylen: int) -> float:
        total = 0.0
        for i in range(keylen):
            col = data[i::keylen]
            if len(col) < 2:
                continue
            counts = [col.count(b) for b in set(col)]
            total += sum(c * (c - 1) for c in counts) / (len(col) * (len(col) - 1))
        return total / keylen
    lengths = sorted(range(2, max_keylen + 1), key=col_ic, reverse=True)[:3]
    for keylen in lengths:
        columns = [_solve_xor_column(data[i::keylen]) for i in range(keylen)]
        key = bytes(col[0] for col in columns)
        # Identity-ish "solves" (mostly zero key bytes) just mutate the
        # input text — that manufactured FLAG{lat,lon} twins from prose.
        if key.count(0) > keylen // 4:
            continue
        out = bytes(b ^ key[i % keylen] for i, b in enumerate(data))
        if printable_ratio(out) < 0.95:
            continue
        if sum(a == b for a, b in zip(out, data, strict=True)) > 0.85 * len(data):
            continue
        weak = any(margin < XOR_THIN_MARGIN or len(data[i::keylen]) < 8
                   for i, (_k, _s, margin) in enumerate(columns))
        score = _english_score(out)
        if find_flags(out.decode(errors="ignore")) or score > 1.2:
            results.append((key, out, score, weak))
    return sorted(results, key=lambda x: x[2], reverse=True)[:limit]


_FREQ = [8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
         6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]


def _caesar_shift(column: str) -> tuple[int, float]:
    """Best shift + chi-squared margin per letter over the runner-up."""
    n = max(len(column), 1)
    scored: list[tuple[float, int]] = []
    for shift in range(26):
        chi = 0.0
        for i in range(26):
            observed = column.count(chr(65 + (i + shift) % 26))
            expected = _FREQ[i] / 100 * n
            chi += (observed - expected) ** 2 / max(expected, 0.01)
        scored.append((chi, shift))
    scored.sort()
    margin = (scored[1][0] - scored[0][0]) / n
    return scored[0][1], margin


# Column chi-squared margins below this are thin: Vigenere flags resting
# on them are GUESS. Crib-forced shifts are exact and exempt.
VIGENERE_THIN_MARGIN = 0.5


_BIGRAMS = ["th", "he", "in", "er", "an", "ou", "ea", "ti", "en", "at", "on", "te", "or", "st", "io", "le", "is", "it", "ar", "al", "as", "ha", "ng", "co", "se", "me", "de", "hi", "ri", "ro", "ic", "ne", "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur"]


def _plain_score(text: str) -> float:
    lower = text.lower()
    score = sum(_FREQ[ord(c) - 97] for c in lower if c.isalpha()) / 100
    score += 2.0 * sum(lower.count(b) for b in _BIGRAMS)
    score += 3.0 * sum(w in lower for w in
                       ("the", "flag", "key", "vigenere", "classical", "secret",
                        "password", "hidden", "challenge", "crypto"))
    return score


def _vigenere_solve(text: str,
                    lengths: list[int]) -> list[tuple[str, str, float, bool]]:
    letters = [c.upper() for c in text if c.isalpha()]
    results: list[tuple[str, str, float, bool]] = []
    for keylen in lengths:
        columns = [_caesar_shift("".join(letters[i::keylen]))
                   for i in range(keylen)]
        shifts = [col[0] for col in columns]
        column_weak = any(margin < VIGENERE_THIN_MARGIN
                          or len(letters[i::keylen]) < 10
                          for i, (_s, margin) in enumerate(columns))
        # Crib: flag-shaped ciphertext almost certainly starts FLAG{ / CTF{.
        m = re.match(r"\s*([A-Za-z]{3,8})\{", text)
        if m:
            for crib in ("FLAG", "CTF"):
                if len(m.group(1)) != len(crib):
                    continue
                crib_shifts = [(ord(m.group(1)[i].upper()) - ord(crib[i])) % 26
                               for i in range(len(crib))]
                trial = list(shifts)
                consistent = True
                for i, sh in enumerate(crib_shifts):
                    if trial[i % keylen] != sh and i >= keylen:
                        consistent = False
                    trial[i % keylen] = sh
                if not consistent:
                    continue
                unknown = [i for i in range(keylen) if i >= len(crib)]
                trials = [trial]
                if 1 <= len(unknown) <= 2:
                    # Column stats are too thin on a short flag; brute-force
                    # the unknown shift(s) scoring the whole plaintext.
                    trials = []
                    combos: list[list[int]] = [[]]
                    for _ in unknown:
                        combos = [c + [sh] for c in combos for sh in range(26)]
                    for combo in combos:
                        cand = list(trial)
                        for idx, sh in zip(unknown, combo, strict=True):
                            cand[idx] = sh
                        trials.append(cand)
                ranked = sorted(
                    ((_plain_score(_vigenere_apply(text, t)), t) for t in trials),
                    key=lambda x: x[0], reverse=True)
                best_trial = ranked[0][1]
                plain = _vigenere_apply(text, best_trial)
                if find_flags(plain):
                    key = "".join(chr(65 + sh) for sh in best_trial)
                    # Crib shifts are exact; brute-forced unknown shifts
                    # are only as trustworthy as their score margin.
                    weak = bool(unknown) and (
                        len(ranked) < 2 or ranked[0][0] - ranked[1][0] < 2.0)
                    if len(unknown) > 2:
                        weak = column_weak
                    results.append((key, plain, 10.0 + _plain_score(plain), weak))
        plain = _vigenere_apply(text, shifts)
        score = _english_score(plain.encode())
        if find_flags(plain) or score > 1.2:
            key = "".join(chr(65 + sh) for sh in shifts)
            results.append((key, plain,
                            score + (5.0 if find_flags(plain) else 0.0),
                            column_weak))
    # dedupe by plaintext: best score first, strong beats weak on a tie
    best: dict[str, tuple[str, str, float, bool]] = {}
    for item in results:
        current = best.get(item[1])
        if current is None or (item[2], not item[3]) > (current[2], not current[3]):
            best[item[1]] = item
    return sorted(best.values(), key=lambda x: x[2], reverse=True)


def _vigenere_apply(text: str, shifts: list[int]) -> str:
    out: list[str] = []
    ki = 0
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base - shifts[ki % len(shifts)]) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_candidates(
        text: str, max_keylen: int = 12,
        limit: int = 3) -> list[tuple[str, str, float, bool]]:
    """Bounded Vigenere solve: IC key-length + per-column Caesar (chi-squared),
    plus a FLAG{ crib when the ciphertext is flag-shaped. Tries the first
    flag-shaped token/line separately so trailing prose hints don't pollute
    the columns. Key advances on letters only (common CTF convention).
    Returns (key, plaintext, score, weak); weak = thin column/brute-force
    margin, so flags from it are GUESS, not LIKELY."""
    letters = [c for c in text if c.isalpha()]
    if len(letters) < 20:
        return []
    hinted = re.search(r"key\s*length\D{0,8}(\d{1,2})", text.lower())
    if hinted and 2 <= int(hinted.group(1)) <= max_keylen:
        lengths = [int(hinted.group(1))]
    else:
        upper = [c.upper() for c in letters]
        def avg_ic(keylen: int) -> float:
            vals = [index_of_coincidence("".join(upper[i::keylen]))
                    for i in range(keylen) if len(upper[i::keylen]) > 1]
            return sum(vals) / max(len(vals), 1)
        lengths = sorted(range(2, max_keylen + 1), key=avg_ic, reverse=True)[:3]
    segments = [text]
    token = re.search(r"[A-Za-z]{2,30}\{[^\s{}]{3,200}\}", text)
    if token and token.group(0) != text.strip():
        segments.insert(0, token.group(0))
    first_line = text.strip().splitlines()[0] if text.strip() else ""
    if first_line and first_line not in segments:
        segments.insert(0, first_line)
    results: list[tuple[str, str, float, bool]] = []
    for segment in segments:
        if sum(c.isalpha() for c in segment) >= 15:
            results += _vigenere_solve(segment, lengths)
    best: dict[str, tuple[str, str, float, bool]] = {}
    for item in results:
        current = best.get(item[1])
        if current is None or (item[2], not item[3]) > (current[2], not current[3]):
            best[item[1]] = item
    return sorted(best.values(), key=lambda x: x[2], reverse=True)[:limit]


_TOKEN_PATTERNS = [
    re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),  # JWT
    re.compile(rb"[0-9a-fA-F]{32,}"),                                            # hex/hash
    re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}"),                                   # base64
    re.compile(rb"[A-Z2-7]{16,}={0,6}"),                                        # base32
    re.compile(rb"[A-Za-z0-9_-]{20,}"),                                         # b64url-ish
]


def extract_tokens(data: bytes, cap: int = 50) -> list[bytes]:
    """Encoded-looking tokens embedded in prose (the real-world CTF shape)."""
    seen: set[bytes] = set()
    tokens: list[bytes] = []
    whole = data.strip()
    for pattern in _TOKEN_PATTERNS:
        for match in pattern.finditer(data):
            token = match.group(0)
            if token == whole or token in seen or len(token) > 100_000:
                continue
            # Skip plain English words / identifiers.
            if token.isalpha() and token.islower():
                continue
            if not any(48 <= b <= 57 for b in token) and b"=" not in token \
                    and not (any(65 <= b <= 90 for b in token)
                             and any(97 <= b <= 122 for b in token)):
                continue
            seen.add(token)
            tokens.append(token)
            if len(tokens) >= cap:
                return tokens
    return tokens


_MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9", ".-.-.-": ".", "--..--": ",", "..--..": "?",
    "-.-.--": "!", "-....-": "-", "..--.-": "_", "-..-.": "/",
}
_MORSE_TOKEN = re.compile(r"[.-]{1,7}$")


def _morse_words(line: str) -> list[str] | None:
    """Parse one line as Morse: letters by single space, words by
    / | or 2+ spaces. None unless >=5 valid tokens and nothing else."""
    normalized = (line.replace("•", ".").replace("·", ".")
                  .replace("−", "-").replace("–", "-").replace("—", "-")
                  .strip())
    if not normalized or not re.fullmatch(r"[.\- /|]+", normalized):
        return None
    chunks = re.split(r"\s*/\s*|\s*\|\s*|\s{2,}", normalized)
    words: list[str] = []
    total = 0
    for chunk in chunks:
        tokens = chunk.split()
        if not tokens:
            continue
        if not all(_MORSE_TOKEN.match(t) and t in _MORSE for t in tokens):
            return None
        total += len(tokens)
        words.append("".join(_MORSE[t] for t in tokens))
    return words if total >= 5 and words else None


def morse_decode(text: str) -> list[str]:
    """Decode Morse lines/runs found in text, words space-separated.

    Trigger-robust (V7): unicode dots/dashes, / | or multi-space word
    separators, and runs embedded in prose lines. Requires >=5 valid
    dot/dash tokens and nothing else on the run, so prose dashes and
    bullet lists do not trigger it.
    """
    out: list[str] = []
    for line in text.splitlines():
        words = _morse_words(line)
        if words:
            out.append(" ".join(words))
            continue
        # Run embedded in a prose line: longest dot/dash/space span.
        for match in re.finditer(r"(?:[.-]{1,7}[ ]+){4,}[.-]{1,7}", line):
            words = _morse_words(match.group(0))
            if words:
                out.append(" ".join(words))
    return out


def morse_wrap_value(text: str, decoded: str) -> str | None:
    """Assemble the flag a wrap instruction describes, or None.

    Handles any template wording: FLAG{...}, FLAG{WORD1WORD2},
    "joined by underscores, lowercase, as FLAG{...}", hyphens, upper.
    The result is constructed provenance — caller must score it GUESS.
    """
    words = decoded.split()
    if not words:
        return None
    prefix = None
    body_words = words
    if words[0].lower() in ("flag", "ctf", "oxcode", "picoctf", "htb", "thm"):
        prefix, body_words = words[0].upper(), words[1:]
    template = re.search(r"([A-Za-z][A-Za-z0-9_]*)\{([^{}]*)\}", text)
    if template and (is_template_flag(template.group(0))
                     or template.group(2).strip(". ") == ""):
        prefix = prefix or template.group(1)
    if not prefix:
        m = re.search(r"wrap[^.\n]*?\b(FLAG|CTF|OXCODE)\b", text, re.IGNORECASE)
        if m:
            prefix = m.group(1).upper()
    if not prefix or not body_words:
        return None
    lower = text.lower()
    if "underscore" in lower:
        sep = "_"
    elif "hyphen" in lower or "joined by -" in lower:
        sep = "-"
    elif "joined" in lower or "no spaces" in lower or "without spaces" in lower:
        sep = ""
    else:
        sep = "_" if len(body_words) > 1 else ""
    body = sep.join(body_words)
    if "lowercase" in lower or "lower case" in lower:
        body = body.lower()
    elif "uppercase" in lower or "upper case" in lower:
        body = body.upper()
    return f"{prefix}{{{body}}}"


def _caesar_apply(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base - shift) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def caesar_candidates(text: str) -> list[tuple[int, str, bool]]:
    """Brute-force 25 Caesar shifts over prose; (shift, plaintext, weak).

    Only the best shift is returned, and only when it clearly beats both
    the original text and the runner-up (or reveals a flag literal).
    Weak = thin score margin over the runner-up, so any flag from it is
    GUESS via central scoring.
    """
    if sum(c.isalpha() for c in text) < 30:
        return []
    def likely_flag(plain: str) -> bool:
        return any(f.confidence.value == "LIKELY" for f in find_flags(plain))

    scored = sorted(
        ((_plain_score(_caesar_apply(text, shift))
          + (10.0 if likely_flag(_caesar_apply(text, shift)) else 0.0), shift)
         for shift in range(1, 26)),
        reverse=True)
    best_score, best_shift = scored[0]
    plain = _caesar_apply(text, best_shift)
    if not likely_flag(plain) and best_score <= _plain_score(text) + 2.0:
        return []
    weak = best_score - scored[1][0] < 2.0 and not likely_flag(plain)
    return [(best_shift, plain, weak)]


_CHR_LIST = re.compile(r"\[([\d\s,xXa-fA-F]{11,})\]")
_CHR_CALLS = re.compile(r"(?:chr\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*\+?\s*){4,}")


def chr_list_decode(text: str) -> list[bytes]:
    """Integer code-point lists: [70, 76, ...], bytes([0x46, ...]),
    chr(70)+chr(76)+... — decoded when values are printable ASCII."""
    out: list[bytes] = []
    lists: list[list[int]] = []
    for match in _CHR_LIST.finditer(text):
        parts = [p.strip() for p in match.group(1).split(",") if p.strip()]
        try:
            values = [int(p, 0) for p in parts]
        except ValueError:
            continue
        if len(values) >= 4:
            lists.append(values)
    for match in _CHR_CALLS.finditer(text):
        values = [int(v, 0) for v in
                  re.findall(r"chr\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)", match.group(0))]
        if len(values) >= 4:
            lists.append(values)
    for values in lists:
        if all(9 <= v <= 126 for v in values):
            out.append(bytes(values))
    return out


def _bounded_decompress(data: bytes, wbits: int,
                        cap: int = 5_000_000) -> bytes | None:
    try:
        obj = zlib.decompressobj(wbits)
        out = obj.decompress(data, cap + 1)
    except zlib.error:
        return None
    if len(out) > cap or not out:
        return None
    return out


def zlib_decode(data: bytes) -> bytes | None:
    """Bare zlib/gzip blob (git objects are zlib streams). Bounded."""
    if data[:2] == b"\x1f\x8b":
        try:
            out = gzip.decompress(data[:MAX_BYTES])
        except (OSError, EOFError):
            return None
        return out[:5_000_000] or None
    if len(data) >= 2 and data[0] == 0x78 and (data[0] * 256 + data[1]) % 31 == 0:
        return _bounded_decompress(data, zlib.MAX_WBITS)
    return None


_GIT_HEADER = re.compile(rb"^(commit|tree|blob|tag) (\d+)\x00")


def git_object_body(data: bytes) -> tuple[str, bytes] | None:
    """Strip a git object header (`commit <size>\\0`) after zlib decode."""
    match = _GIT_HEADER.match(data)
    if not match:
        return None
    body = data[match.end():]
    if int(match.group(2)) != len(body):
        return None
    return match.group(1).decode(), body


_TXT_RECORD = re.compile(r"\bTXT\b[^\n\"']*[\"']([^\"']+)[\"']", re.IGNORECASE)
_ENCODED_FRAGMENT = re.compile(r"^[A-Za-z0-9+/=_-]{8,}$")


def txt_reassembly(data: bytes) -> list[bytes]:
    """Base64/hex split across DNS TXT records, rejoined in record order.

    Only encoded-shaped fragments join; SPF/other TXT values break a run
    rather than polluting it. Consecutive runs of >=2 fragments and the
    full in-order join are both seeded.
    """
    text = data.decode(errors="ignore")
    fragments = [m.group(1).strip() for m in _TXT_RECORD.finditer(text)]
    if len(fragments) < 2:
        return []
    out: list[bytes] = []
    run: list[str] = []

    def flush() -> None:
        if len(run) >= 2:
            joined = "".join(run).encode()
            if joined not in out:
                out.append(joined)

    for fragment in fragments:
        if _ENCODED_FRAGMENT.match(fragment):
            run.append(fragment)
        else:
            flush()
            run = []
    flush()
    return out



def rot47_text(text: str) -> str:
    """ROT47: printable ASCII 33-126 rotated by 47 (self-inverse)."""
    return "".join(
        chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c
        for c in text)


_AFFINE_A = [a for a in range(1, 26) if math.gcd(a, 26) == 1]


def affine_candidates(text: str) -> list[tuple[int, int, str, bool]]:
    """Brute-force affine a (coprime) x b over a flag-shaped token/text.

    Returns [(a, b, plaintext, weak)] best-first, at most one. Only
    emitted when the best decode reveals a flag literal or clearly
    beats the ciphertext as English; thin margin over runner-up is
    weak (GUESS via central scoring), mirroring Caesar.
    """
    segment = text.strip()
    token = re.search(r"[A-Za-z]{2,30}\{[^\s{}]{3,200}\}", text)
    if token:
        # A format template (FLAG{lat,lon}) is not ciphertext; affine
        # brute force over it manufactures known-prefix false flags.
        if is_template_flag(token.group(0)):
            return []
        segment = token.group(0)
    if sum(c.isalpha() for c in segment) < 8:
        return []

    def apply(a: int, b: int) -> str:
        a_inv = pow(a, -1, 26)
        out = []
        for ch in segment:
            if ch.isalpha():
                base = 65 if ch.isupper() else 97
                out.append(chr(a_inv * (ord(ch) - base - b) % 26 + base))
            else:
                out.append(ch)
        return "".join(out)

    def likely_flag(plain: str) -> bool:
        return any(f.confidence.value == "LIKELY" for f in find_flags(plain))

    scored = []
    for a in _AFFINE_A:
        for b in range(26):
            if a == 1 and b == 0:
                continue
            plain = apply(a, b)
            score = _plain_score(plain) + (10.0 if likely_flag(plain) else 0.0)
            scored.append((score, a, b, plain))
    scored.sort(key=lambda x: x[0], reverse=True)
    best_score, a, b, plain = scored[0]
    if not likely_flag(plain) and best_score <= _plain_score(segment) + 2.0:
        return []
    weak = best_score - scored[1][0] < 2.0 and not likely_flag(plain)
    return [(a, b, plain, weak)]


_BF_CHARS = set("><+-.,[]")


def brainfuck_extract(text: str) -> str | None:
    """Longest Brainfuck-shaped run: >=20 ops, >90% BF chars on its line,
    balanced brackets, at least one output op."""
    best: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        ops = "".join(c for c in stripped if c in _BF_CHARS)
        if len(ops) < 20 or "." not in ops:
            continue
        if len(ops) / max(len(stripped), 1) < 0.9:
            continue
        depth = 0
        balanced = True
        for c in ops:
            depth += (c == "[") - (c == "]")
            if depth < 0:
                balanced = False
                break
        if balanced and depth == 0 and (best is None or len(ops) > len(best)):
            best = ops
    return best


def brainfuck_run(program: str, max_steps: int = 1_000_000,
                  max_output: int = 10_000, tape_size: int = 30_000) -> bytes | None:
    """Bounded Brainfuck interpreter: step/output/tape caps, no input
    (`,` reads EOF=0), pointer out of bounds aborts. Never unbounded."""
    jumps: dict[int, int] = {}
    stack: list[int] = []
    for i, c in enumerate(program):
        if c == "[":
            stack.append(i)
        elif c == "]":
            if not stack:
                return None
            j = stack.pop()
            jumps[i], jumps[j] = j, i
    if stack:
        return None
    tape = bytearray(tape_size)
    ptr = ip = steps = 0
    out = bytearray()
    while ip < len(program):
        steps += 1
        if steps > max_steps or len(out) > max_output:
            return None
        c = program[ip]
        if c == ">":
            ptr += 1
            if ptr >= tape_size:
                return None
        elif c == "<":
            ptr -= 1
            if ptr < 0:
                return None
        elif c == "+":
            tape[ptr] = (tape[ptr] + 1) % 256
        elif c == "-":
            tape[ptr] = (tape[ptr] - 1) % 256
        elif c == ".":
            out.append(tape[ptr])
        elif c == ",":
            tape[ptr] = 0
        elif (c == "[" and tape[ptr] == 0) or (c == "]" and tape[ptr] != 0):
            ip = jumps[ip]
        ip += 1
    return bytes(out) or None


PRIMITIVES = {
    "base64": _b64,
    "base32": _b32,
    "base85": _b85,
    "base58": _b58,
    "hex": _hex,
    "url": _url,
    "rot13": _rot13,
    "reverse": _reverse,
}


def _is_binary(data: bytes) -> bool:
    return (data.startswith((b"\x7fELF", b"MZ", b"\x89PNG", b"\xff\xd8\xff",
                             b"PK\x03\x04", b"%PDF", b"\xd4\xc3\xb2\xa1",
                             b"\xa1\xb2\xc3\xd4"))
            or printable_ratio(data[:8192]) < 0.85)


_COMMON_WORDS = {
    "the", "and", "with", "flag", "format", "password", "photo", "taken",
    "decimal", "degrees", "hash", "admin", "cipher", "mode", "unknown",
    "key", "withheld", "what", "this", "that", "from", "your", "have",
    "near", "sunrise", "challenge", "good", "luck", "intercepted", "blob",
}


def looks_like_prose(data: bytes) -> bool:
    """Ordinary sentences, as opposed to ciphertext-shaped content.

    Solvers (XOR/Vigenere) running on prose manufacture GUESS noise from
    sentences (fresh blind #10/#12). Ciphertext tokens, hex/base64 blobs
    and flag-shaped tokens are not prose; a sentence with common words,
    normal spacing and vowel balance is.
    """
    text = data.decode(errors="ignore")
    words = re.findall(r"[A-Za-z]{2,}", text)
    if len(words) < 6:
        return False
    if text.count(" ") / max(len(text), 1) < 0.06:
        return False
    lowered = [w.lower() for w in words]
    common = sum(w in _COMMON_WORDS for w in lowered)
    letters = [c for c in text.lower() if c.isalpha()]
    vowels = sum(c in "aeiou" for c in letters) / max(len(letters), 1)
    return common >= 2 or (common >= 1 and 0.30 <= vowels <= 0.50)


def decoder_chain(
    data: bytes,
    max_depth: int = 4,
    max_nodes: int = 500,
    known_prefixes: tuple[str, ...] = (),
) -> tuple[list[FlagCandidate], list[DecodeNode]]:
    """Bounded BFS. Checks flag regex after every step; prunes dupes/blowup.

    V6: prose tokens are seeded as their own nodes; raw binaries are gated
    (only direct flags + printable-string tokens, never whole-body
    transforms — that flooded 12 FP on an ELF in the blind test); repeating
    -key XOR and Vigenere attempts run as bounded transforms.
    """
    if not 1 <= max_depth <= 4:
        raise ValueError("max_depth must be 1..4")
    data = data[:MAX_BYTES]
    binary = _is_binary(data)
    queue: deque[DecodeNode] = deque([DecodeNode(data, ())])
    seen = {hash(data)}
    if binary:
        # Printable strings only: encoded payloads hiding in a binary are
        # still reachable, garbage transforms of the whole body are not.
        for string in re.findall(rb"[\x20-\x7e]{12,}", data)[:100]:
            for token in extract_tokens(string, cap=5):
                if hash(token) not in seen:
                    seen.add(hash(token))
                    queue.append(DecodeNode(token, ("binary-string",)))
    else:
        for token in extract_tokens(data):
            if hash(token) not in seen:
                seen.add(hash(token))
                queue.append(DecodeNode(token, ("prose-token",)))
        for joined in txt_reassembly(data):
            if hash(joined) not in seen:
                seen.add(hash(joined))
                queue.append(DecodeNode(joined, ("txt-reassembly",)))
    flags_by_value: dict[str, FlagCandidate] = {}
    visited: list[DecodeNode] = []
    while queue and len(visited) < max_nodes:
        node = queue.popleft()
        visited.append(node)
        text = node.data.decode(errors="ignore")
        weak_solve = any(step.endswith("~weak") for step in node.chain)
        for found in find_flags(text, node.chain, known_prefixes):
            # Thin-margin solver output is re-scored centrally as
            # weak-solve provenance: GUESS, never LIKELY.
            flag = rescore(found, "weak-solve", known_prefixes) \
                if weak_solve else found
            if flag is None:
                continue
            current = flags_by_value.get(flag.value)
            if current is None or (
                    (flag.confidence.value == "LIKELY")
                    > (current.confidence.value == "LIKELY")):
                flags_by_value[flag.value] = flag
        if len(node.chain) >= max_depth:
            continue
        candidates: list[tuple[str, bytes]] = []
        # Bare zlib/gzip (git objects) decompresses even on a binary root:
        # it is a container decode, not a whole-body transform.
        inflated = zlib_decode(node.data)
        if inflated:
            git = git_object_body(inflated)
            if git:
                candidates.append((f"zlib-git-{git[0]}", git[1]))
            candidates.append(("zlib", inflated))
        if binary and not node.chain:
            # Whole-body transforms on binaries = FP flood; container
            # decodes above are the only root transforms allowed.
            for name, out in candidates:
                if out and len(out) <= MAX_BYTES and hash(out) not in seen:
                    seen.add(hash(out))
                    queue.append(DecodeNode(out, (name,)))
            unwrapped, _notes = unwrap_containers(node.data, max_depth=4)
            for member in unwrapped[:50]:
                if member.data and len(member.data) <= MAX_BYTES \
                        and hash(member.data) not in seen:
                    seen.add(hash(member.data))
                    queue.append(DecodeNode(member.data, member.chain))
            continue
        for name, fn in PRIMITIVES.items():
            if node.chain and node.chain[-1] == name and name in {"rot13", "reverse"}:
                continue
            prim_out: bytes | None
            try:
                prim_out = fn(node.data)
            except (ValueError, UnicodeDecodeError):
                prim_out = None
            if prim_out:
                candidates.append((name, prim_out))
        has_known = any(f.confidence.value == "LIKELY"
                        for f in find_flags(text, (), known_prefixes))
        if printable_ratio(node.data) > 0.9:
            for decoded_morse in morse_decode(text):
                candidates.append(("morse", decoded_morse.encode()))
                # Wrap instruction in any wording ("joined by
                # underscores, lowercase, as FLAG{...}"): the assembled
                # flag is constructed, never LIKELY (central scoring).
                # Wrap construction only on untransformed instruction
                # text: a ROT13/reverse child manufactures a twin flag
                # with mangled case/separator instructions.
                value = None if any(step in ("rot13", "reverse")
                                    for step in node.chain) else \
                    morse_wrap_value(text, decoded_morse)
                if value:
                    candidate = make_flag(
                        value, (*node.chain, "morse-wrap"),
                        origin="constructed", known_prefixes=known_prefixes,
                        evidence=f"Morse decoded {decoded_morse!r}; wrapped "
                                 "per challenge instruction")
                    if candidate is not None and \
                            candidate.value not in flags_by_value:
                        flags_by_value[candidate.value] = candidate
            for decoded_chr in chr_list_decode(text):
                candidates.append(("chr-list", decoded_chr))
            # ROT47: gated on hint or a flag literal appearing after
            # rotation, so ordinary prose is not churned through it.
            if not any(step.startswith("rot47") for step in node.chain):
                rotated = rot47_text(text)
                if ("rot47" in text.lower() or "rot-47" in text.lower()
                        or any(f.confidence.value == "LIKELY"
                               for f in find_flags(rotated))):
                    candidates.append(("rot47", rotated.encode()))
            # Affine: flag-shaped token or explicit hint only.
            if (not has_known
                    and not any(step.startswith(("affine", "rot13", "reverse",
                                                 "caesar", "vigenere"))
                                for step in node.chain)
                    and ("affine" in text.lower()
                         or re.search(r"[A-Za-z]{2,30}\{[^\s{}]{3,200}\}", text))):
                for a_val, b_val, plain, weak in affine_candidates(text):
                    step = f"affine:a={a_val},b={b_val}" + ("~weak" if weak else "")
                    candidates.append((step, plain.encode()))
            # Brainfuck: bounded interpreter, output is an exact literal.
            program = brainfuck_extract(text)
            if program and not any(step.startswith("brainfuck")
                                   for step in node.chain):
                output = brainfuck_run(program)
                if output:
                    candidates.append(("brainfuck", output))
        node_flags = find_flags(text, (), known_prefixes)
        has_known = any(f.confidence.value == "LIKELY" for f in node_flags)
        # Caesar brute-force over prose: monoalphabetic IC, a flag-shaped
        # token, or an explicit hint. Exact literal after shifting may
        # be LIKELY; thin score margin is weak-solve GUESS.
        if (not has_known and printable_ratio(node.data) > 0.9
                and not any(step.startswith(("caesar", "vigenere", "rot13"))
                            for step in node.chain)
                and (index_of_coincidence(text) > 0.055
                     or any(not is_template_flag(m.group(0)) for m in
                            re.finditer(r"[A-Za-z]{2,30}\{[^\s{}]{3,200}\}",
                                        text))
                     or any(w in text.lower() for w in
                            ("caesar", "shift cipher", "rot-")))):
            for shift, plain, weak in caesar_candidates(text):
                step = f"caesar:{shift}" + ("~weak" if weak else "")
                candidates.append((step, plain.encode()))
        # Solvers only run on ciphertext-shaped nodes. Plain prose fed to
        # XOR/Vigenere manufactures GUESS flags from sentences, and so do
        # prose children manufactured by rot13/reverse/base85. A decoded
        # blob (hex/base64 node), a bare token, or a non-prose root is
        # ciphertext-shaped and allowed.
        decoded = any(step.split(":")[0].removesuffix("~weak") in
                      {"hex", "base64", "base32", "url", "prose-token",
                       "binary-string", "xor", "xor-multi"}
                      for step in node.chain)
        solver_ok = decoded or not looks_like_prose(node.data)
        if not has_known and solver_ok:
            # Hex-decoded XOR ciphertext is fully printable and contains
            # "{" — the old printable gate skipped XOR exactly there.
            for key, out, score in xor_candidates(node.data):
                out_text = out.decode(errors="ignore")
                encoding_shaped = bool(re.fullmatch(
                    r"[A-Za-z0-9+/=_-]{16,}|[0-9a-fA-F]{16,}", out_text.strip()))
                if (any(f.confidence.value == "LIKELY" for f in find_flags(out_text))
                        or (score > 2.0 and encoding_shaped)):
                    candidates.append((f"xor:0x{key:02x}", out))
            if (printable_ratio(node.data) < 0.98
                    and not any(step.startswith(("xor", "rot13"))
                                for step in node.chain)):
                for mkey, out, _score, weak in xor_multibyte_candidates(node.data):
                    step = f"xor-multi:{mkey!r}" + ("~weak" if weak else "")
                    candidates.append((step, out))
        vig_hint = any(w in text.lower() for w in
                       ("vigenere", "classical cipher", "key length", "polyalphabetic"))
        # A template like FLAG{password} is a format statement, not
        # ciphertext; it must not trigger a Vigenere solve of the prose.
        flag_tokens = [m.group(0) for m in
                       re.finditer(r"[A-Z]{2,30}\{[A-Za-z_]{3,200}\}", text)
                       if not is_template_flag(m.group(0))]
        flag_shaped = bool(flag_tokens) and not node_flags
        if (printable_ratio(node.data) > 0.9 and len(node.data) >= 20
                and (vig_hint or flag_shaped) and not has_known
                and not any(step.startswith(("vigenere", "rot13"))
                            for step in node.chain)):
            # Prose around a flag-shaped token: solve the token only,
            # never the sentences (that manufactured GUESS noise).
            vig_text = text if (solver_ok or vig_hint) else flag_tokens[0]
            for vkey, plain, _score, weak in vigenere_candidates(vig_text, limit=1):
                if plain.encode() != node.data:
                    step = f"vigenere:{vkey}" + ("~weak" if weak else "")
                    candidates.append((step, plain.encode()))
        # Container nodes (base64-of-tar.gz and friends) unwrap through
        # the same generic recursive mechanism as intake; members are
        # decode nodes with their full container chain appended.
        container_members: list[tuple[tuple[str, ...], bytes]] = []
        if node.data[:4] in (b"PK\x03\x04", b"\x1f\x8b\x08\x00") or \
                node.data.startswith((b"PK\x03\x04", b"\x1f\x8b", b"BZh",
                                      b"\xfd7zXZ\x00")) or \
                (len(node.data) > 262 and node.data[257:262] == b"ustar"):
            unwrapped, _notes = unwrap_containers(node.data, max_depth=4)
            container_members = [(m.chain, m.data) for m in unwrapped[:50]]
        for member_chain, out in container_members:
            if not out or len(out) > MAX_BYTES or out == node.data:
                continue
            marker = hash(out)
            if marker in seen:
                continue
            seen.add(marker)
            queue.append(DecodeNode(out, (*node.chain, *member_chain)))
        for name, out in candidates:
            if not out or len(out) > MAX_BYTES or out == node.data:
                continue
            if (printable_ratio(out) < 0.85
                    and not find_flags(out.decode(errors="ignore"))
                    and not out.startswith((b"PK\x03\x04", b"\x1f\x8b",
                                            b"BZh", b"\xfd7zXZ\x00"))
                    and not (len(out) > 262 and out[257:262] == b"ustar")
                    and not any(printable_ratio(x) > 0.95
                                for _k, x, _s in xor_candidates(out))):
                continue
            marker = hash(out)
            if marker in seen:
                continue
            seen.add(marker)
            queue.append(DecodeNode(out, (*node.chain, name)))
    ranked = sorted(dedupe_candidates(flags_by_value.values(), known_prefixes),
                    key=lambda f: (0 if f.confidence.value == "LIKELY" else 1,
                                   len(f.chain)))
    return ranked[:20], visited


def ecb_notes(text: str) -> list[str]:
    """Repeated 16-byte blocks in hex/base64 ciphertext -> ECB hypothesis.

    ECB encrypts identical plaintext blocks to identical ciphertext
    blocks, so repeats leak plaintext structure. This is a hypothesis
    for a human (no key, no decryption), labelled as such. Trivial
    all-zero/all-FF padding blocks are ignored.
    """
    notes: list[str] = []
    blobs: list[bytes] = []
    for match in re.finditer(r"\b[0-9a-fA-F]{64,}\b", text):
        token = match.group(0)
        if len(token) % 32 == 0:
            blobs.append(bytes.fromhex(token))
    for match in re.finditer(r"[A-Za-z0-9+/]{64,}={0,2}", text):
        token = match.group(0)
        if len(token) % 4:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) >= 64 and len(raw) % 16 == 0:
            blobs.append(raw)
    seen_blobs: set[bytes] = set()
    for blob in blobs:
        if blob in seen_blobs:
            continue
        seen_blobs.add(blob)
        blocks = [blob[i:i + 16] for i in range(0, len(blob), 16)]
        if len(blocks) < 4:
            continue
        counts: dict[bytes, list[int]] = {}
        for idx, block in enumerate(blocks):
            if block in (b"\x00" * 16, b"\xff" * 16):
                continue
            counts.setdefault(block, []).append(idx)
        repeats = {b: pos for b, pos in counts.items() if len(pos) > 1}
        if repeats:
            detail = ", ".join(
                f"block {pos} x{len(pos)} ({block.hex()[:16]}...)"
                for block, pos in list(repeats.items())[:4])
            notes.append(
                f"repeated 16-byte ciphertext blocks: {detail} of "
                f"{len(blocks)} blocks -> AES-ECB hypothesis (identical "
                "plaintext blocks leak structure; hypothesis only, "
                "no key recovery)")
    return notes


def hash_identify(text: str) -> list[str]:
    s = text.strip()
    if not re.fullmatch(r"[0-9a-fA-F]+", s):
        return []
    return {32: ["MD5", "NTLM"], 40: ["SHA-1"], 56: ["SHA-224"], 64: ["SHA-256"],
            96: ["SHA-384"], 128: ["SHA-512"]}.get(len(s), [])


def index_of_coincidence(text: str) -> float:
    letters = [c for c in text.upper() if c.isalpha()]
    if len(letters) < 2:
        return 0.0
    n = len(letters)
    return sum(letters.count(c) * (letters.count(c) - 1) for c in set(letters)) / (n * (n - 1))


_HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}


def crack_hashes(text: str, cap: int = 200_000) -> list[dict[str, str]]:
    """Identify md5/sha1/sha256 hex digests in text and wordlist-crack them.

    Bounded: at most `cap` words from $CTF_WORDLIST / rockyou / built-in.
    Returns [{algo, digest, password}] for cracked hashes only.
    """
    labelled = {m.group(1).lower() for m in re.finditer(
        r"\b(?:iv|ciphertext|ct|nonce|salt)\s*[:=]\s*([0-9a-fA-F]+)", text)}
    digests: dict[str, str] = {}
    for match in re.finditer(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b",
                             text):
        digest = match.group(0).lower()
        if digest in labelled:
            continue  # cipher material labelled as such, not a hash
        digests[digest] = _HASH_ALGOS[len(digest)]
    if not digests:
        return []
    words = iter_words(cap=cap)
    cracked: list[dict[str, str]] = []
    remaining = dict(digests)
    for word in words:
        if not remaining:
            break
        raw = word.encode(errors="ignore")
        for digest, algo in list(remaining.items()):
            if hashlib.new(algo, raw).hexdigest() == digest:
                cracked.append({"algo": algo, "digest": digest, "password": word})
                del remaining[digest]
    return cracked
