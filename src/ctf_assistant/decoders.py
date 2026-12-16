from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import math
import re
from collections import deque
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from .flags import dedupe_candidates, find_flags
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


def _solve_xor_column(column: bytes) -> tuple[int, float]:
    best_key, best_score = 0, -1e18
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
        if score > best_score:
            best_key, best_score = key, score
    return best_key, best_score


def xor_multibyte_candidates(data: bytes, max_keylen: int = 16,
                             limit: int = 3) -> list[tuple[bytes, bytes, float]]:
    """Bounded repeating-key XOR attempt: IC key-length guess + column solve.

    Only returns plaintexts that contain a flag or score as English, so it
    does not flood candidates on random binary.
    """
    if not 40 <= len(data) <= 65536:
        return []
    # Known-plaintext crib first: FLAG{ / CTF{ at offset 0.
    results: list[tuple[bytes, bytes, float]] = []
    for crib in (b"FLAG{", b"CTF{"):
        for keylen in range(2, min(max_keylen, len(crib)) + 1):
            key = bytes(data[i] ^ crib[i % len(crib)] for i in range(min(keylen, len(data))))
            if len(key) < keylen:
                continue
            out = bytes(b ^ key[i % keylen] for i, b in enumerate(data))
            if printable_ratio(out) > 0.95 and find_flags(out.decode(errors="ignore")):
                results.append((key, out, 10.0))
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
        key = bytes(_solve_xor_column(data[i::keylen])[0] for i in range(keylen))
        out = bytes(b ^ key[i % keylen] for i, b in enumerate(data))
        if printable_ratio(out) < 0.95:
            continue
        score = _english_score(out)
        if find_flags(out.decode(errors="ignore")) or score > 1.2:
            results.append((key, out, score))
    return sorted(results, key=lambda x: x[2], reverse=True)[:limit]


_FREQ = [8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
         6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]


def _caesar_shift(column: str) -> int:
    best_shift, best_chi = 0, math.inf
    n = max(len(column), 1)
    for shift in range(26):
        chi = 0.0
        for i in range(26):
            observed = column.count(chr(65 + (i + shift) % 26))
            expected = _FREQ[i] / 100 * n
            chi += (observed - expected) ** 2 / max(expected, 0.01)
        if chi < best_chi:
            best_shift, best_chi = shift, chi
    return best_shift


_BIGRAMS = ["th", "he", "in", "er", "an", "ou", "ea", "ti", "en", "at", "on", "te", "or", "st", "io", "le", "is", "it", "ar", "al", "as", "ha", "ng", "co", "se", "me", "de", "hi", "ri", "ro", "ic", "ne", "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur"]


def _plain_score(text: str) -> float:
    lower = text.lower()
    score = sum(_FREQ[ord(c) - 97] for c in lower if c.isalpha()) / 100
    score += 2.0 * sum(lower.count(b) for b in _BIGRAMS)
    score += 3.0 * sum(w in lower for w in
                       ("the", "flag", "key", "vigenere", "classical", "secret",
                        "password", "hidden", "challenge", "crypto"))
    return score


def _vigenere_solve(text: str, lengths: list[int]) -> list[tuple[str, str, float]]:
    letters = [c.upper() for c in text if c.isalpha()]
    results: list[tuple[str, str, float]] = []
    for keylen in lengths:
        shifts = [_caesar_shift("".join(letters[i::keylen])) for i in range(keylen)]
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
                best_trial = max(trials,
                                 key=lambda t: _plain_score(_vigenere_apply(text, t)))
                plain = _vigenere_apply(text, best_trial)
                if find_flags(plain):
                    key = "".join(chr(65 + sh) for sh in best_trial)
                    results.append((key, plain, 10.0 + _plain_score(plain)))
        plain = _vigenere_apply(text, shifts)
        score = _english_score(plain.encode())
        if find_flags(plain) or score > 1.2:
            key = "".join(chr(65 + sh) for sh in shifts)
            results.append((key, plain, score + (5.0 if find_flags(plain) else 0.0)))
    # dedupe by plaintext, best score first
    best: dict[str, tuple[str, str, float]] = {}
    for item in results:
        if item[1] not in best or item[2] > best[item[1]][2]:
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


def vigenere_candidates(text: str, max_keylen: int = 12,
                        limit: int = 3) -> list[tuple[str, str, float]]:
    """Bounded Vigenere solve: IC key-length + per-column Caesar (chi-squared),
    plus a FLAG{ crib when the ciphertext is flag-shaped. Tries the first
    flag-shaped token/line separately so trailing prose hints don't pollute
    the columns. Key advances on letters only (common CTF convention)."""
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
    results: list[tuple[str, str, float]] = []
    for segment in segments:
        if sum(c.isalpha() for c in segment) >= 15:
            results += _vigenere_solve(segment, lengths)
    best: dict[str, tuple[str, str, float]] = {}
    for item in results:
        if item[1] not in best or item[2] > best[item[1]][2]:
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
    flags: list[FlagCandidate] = []
    flag_values: set[str] = set()
    visited: list[DecodeNode] = []
    while queue and len(visited) < max_nodes:
        node = queue.popleft()
        visited.append(node)
        text = node.data.decode(errors="ignore")
        for flag in find_flags(text, node.chain, known_prefixes):
            if flag.value not in flag_values:
                flag_values.add(flag.value)
                flags.append(flag)
        if len(node.chain) >= max_depth:
            continue
        if binary and not node.chain:
            continue  # whole-body transforms on binaries = FP flood
        candidates: list[tuple[str, bytes]] = []
        for name, fn in PRIMITIVES.items():
            if node.chain and node.chain[-1] == name and name in {"rot13", "reverse"}:
                continue
            try:
                out = fn(node.data)
            except (ValueError, UnicodeDecodeError):
                out = None
            if out:
                candidates.append((name, out))
        node_flags = find_flags(text, (), known_prefixes)
        has_known = any(f.confidence.value == "LIKELY" for f in node_flags)
        if not has_known:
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
                for mkey, out, _score in xor_multibyte_candidates(node.data):
                    candidates.append((f"xor-multi:{mkey!r}", out))
        vig_hint = any(w in text.lower() for w in
                       ("vigenere", "classical cipher", "key length", "polyalphabetic"))
        flag_shaped = bool(re.search(r"[A-Z]{2,30}\{[A-Za-z_]{3,200}\}", text)) \
            and not node_flags
        if (printable_ratio(node.data) > 0.9 and len(node.data) >= 20
                and (vig_hint or flag_shaped) and not has_known
                and not any(step.startswith(("vigenere", "rot13"))
                            for step in node.chain)):
            for vkey, plain, _score in vigenere_candidates(text, limit=1):
                if plain.encode() != node.data:
                    candidates.append((f"vigenere:{vkey}", plain.encode()))
        for name, out in candidates:
            if not out or len(out) > MAX_BYTES or out == node.data:
                continue
            if (printable_ratio(out) < 0.85
                    and not find_flags(out.decode(errors="ignore"))
                    and not any(printable_ratio(x) > 0.95
                                for _k, x, _s in xor_candidates(out))):
                continue
            marker = hash(out)
            if marker in seen:
                continue
            seen.add(marker)
            queue.append(DecodeNode(out, (*node.chain, name)))
    ranked = sorted(dedupe_candidates(flags, known_prefixes),
                    key=lambda f: (0 if f.confidence.value == "LIKELY" else 1,
                                   len(f.chain)))
    return ranked[:20], visited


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
    digests: dict[str, str] = {}
    for match in re.finditer(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b",
                             text):
        digest = match.group(0).lower()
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
