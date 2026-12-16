from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections import deque
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from .flags import dedupe_candidates, find_flags
from .models import FlagCandidate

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


def xor_candidates(data: bytes, limit: int = 3) -> list[tuple[int, bytes, float]]:
    scored: list[tuple[int, bytes, float]] = []
    for key in range(1, 256):
        out = bytes(b ^ key for b in data[:4096])
        ratio = printable_ratio(out)
        if ratio < 0.95:
            continue
        text = out.lower()
        bonus = sum(w in text for w in (b"flag", b"ctf", b"the", b"key", b"{")) * 0.2
        # Reward outputs that look like another encoding layer (base64/hex),
        # so base64 -> XOR -> base64 chains pick the right key.
        b64_ratio = sum(1 for b in out if chr(b).isalnum() or b in b"+/=") / max(len(out), 1)
        scored.append((key, bytes(b ^ key for b in data), ratio + bonus + b64_ratio))
    return sorted(scored, key=lambda x: x[2], reverse=True)[:limit]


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


def decoder_chain(
    data: bytes,
    max_depth: int = 4,
    max_nodes: int = 500,
    known_prefixes: tuple[str, ...] = (),
) -> tuple[list[FlagCandidate], list[DecodeNode]]:
    """Bounded BFS. Checks flag regex after every step; prunes dupes/blowup."""
    if not 1 <= max_depth <= 4:
        raise ValueError("max_depth must be 1..4")
    queue: deque[DecodeNode] = deque([DecodeNode(data[:MAX_BYTES], ())])
    seen = {hash(data[:MAX_BYTES])}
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
        candidates: list[tuple[str, bytes]] = []
        for name, fn in PRIMITIVES.items():
            if node.chain and node.chain[-1] == name and name in {"rot13", "reverse"}:
                continue
            # ROT13/reverse of a flag-shaped node manufactures false variants,
            # but skipping it also blocks genuine ROT13 challenges (SYNT{...}
            # is flag-shaped). Expand and let dedupe_candidates prune twins
            # when a cleaner flag exists.
            try:
                out = fn(node.data)
            except (ValueError, UnicodeDecodeError):
                out = None
            if out:
                candidates.append((name, out))
        if printable_ratio(node.data) < 0.95 or b"{" not in node.data:
            for key, out, _score in xor_candidates(node.data):
                candidates.append((f"xor:0x{key:02x}", out))
        for name, out in candidates:
            if not out or len(out) > MAX_BYTES or out == node.data:
                continue
            # Keep binary nodes that a single-byte XOR can make printable
            # (e.g. base64 -> XOR -> base64 -> flag).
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
    return dedupe_candidates(flags, known_prefixes), visited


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
