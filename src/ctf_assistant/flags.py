from __future__ import annotations

import codecs
import re
from collections.abc import Iterable

from .models import Confidence, FlagCandidate

# Left boundary: "txtFLAG{...}" glued to a filename is not a flag prefix.
FLAG_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{1,30}\{[\w!.,:;@#%+=/-]{3,200}\}")
CODE_PREFIXES = {"call", "function", "if", "else", "for", "while", "return",
                 "require", "unchecked", "contract", "mapping", "switch",
                 "catch", "struct", "enum", "modifier", "event", "assembly"}
TEMPLATE_BODIES = {"password", "lat,lon", "lat_lon", "lon,lat", "...", "xxx",
                   "xxxx", "your_flag", "your-flag", "flag_here", "flag-here",
                   "insert_flag", "placeholder", "redacted", "the_flag",
                   "flag", "value", "answer", "solution", "name", "user",
                   "username", "id", "token", "secret", "key", "code"}
_COMMON_PREFIXES = {"flag", "ctf", "oxcode", "picoctf", "htb", "thm",
                    "hackthebox", "tryhackme", "pwn", "key"}
DECOY_WORDS = ("fake", "decoy", "example", "sample", "not_the_flag", "nottheflag", "test_flag")
_KNOWN_PREFIXES = _COMMON_PREFIXES
_CONFIDENCE_RANK = {Confidence.CONFIRMED: 3, Confidence.LIKELY: 2, Confidence.GUESS: 1}
_VARIANT_STEPS = {"rot13", "reverse"}


def _prefix_tier(value: str, known_prefixes: tuple[str, ...] = ()) -> int:
    """2 = known flag prefix (FLAG/CTF/OXCODE/given), 1 = generic UPPER, 0 = other.

    SYNT{...} is generic-upper; its ROT13 twin FLAG{...} is known-tier, so
    the twin relation must prune SYNT, never FLAG.
    """
    prefix = value.split("{", 1)[0]
    if prefix in known_prefixes or prefix.lower() in _KNOWN_PREFIXES:
        return 2
    return 1 if prefix.isupper() else 0


def _recognized_prefix(value: str, known_prefixes: tuple[str, ...] = ()) -> bool:
    return _prefix_tier(value, known_prefixes) > 0


def is_template_flag(value: str) -> bool:
    """Placeholder like FLAG{password} / FLAG{lat,lon} from a description."""
    if "{" not in value:
        return False
    body = value.split("{", 1)[1].rstrip("}").lower()
    return (body in TEMPLATE_BODIES or body.startswith(("your_", "insert_", "<"))
            or "..." in body or body.strip("x._-") == "")


def is_code_syntax(value: str) -> bool:
    return value.split("{", 1)[0].lower() in CODE_PREFIXES


def find_flags(
    text: str,
    chain: tuple[str, ...] = (),
    known_prefixes: tuple[str, ...] = (),
) -> list[FlagCandidate]:
    out: list[FlagCandidate] = []
    seen: set[str] = set()
    for match in FLAG_RE.finditer(text):
        value = match.group(0)
        # Filename glued to a known prefix ("inner.txtFLAG{...}" in raw ZIP
        # bytes): recover the real flag instead of inventing txtFLAG.
        raw_prefix, _, rest = value.partition("{")
        for known in sorted(_KNOWN_PREFIXES, key=len, reverse=True):
            if raw_prefix.lower().endswith(known) and raw_prefix.lower() != known:
                value = raw_prefix[len(raw_prefix) - len(known):] + "{" + rest
                break
        if value in seen:
            continue
        seen.add(value)
        if is_template_flag(value) or is_code_syntax(value):
            continue
        prefix = value.split("{", 1)[0]
        lowered = value.lower()
        body = lowered.split("{", 1)[1].rstrip("}")
        if re.match(r"(fake|decoy|example|sample|test_flag|not_the_flag)([_-]|$)",
                    body) or "fake_flag" in body or "decoy_flag" in body:
            confidence = Confidence.GUESS
            evidence = "decoy-like wording; do not submit without verification"
        elif known_prefixes and prefix in known_prefixes:
            confidence = Confidence.LIKELY
            evidence = f"matches known prefix {prefix}; still unverified until checker/CTFd accepts"
        elif prefix.lower() in _KNOWN_PREFIXES:
            confidence = Confidence.LIKELY
            evidence = "known-prefix flag-shaped string in evidence; unverified"
        elif prefix.isupper():
            # Unknown ALL-CAPS prefix (ciphertext, code) over-promised as
            # LIKELY in the blind test; keep it visible but as GUESS.
            confidence = Confidence.GUESS
            evidence = "unknown-prefix flag-shaped string; unverified"
        else:
            confidence = Confidence.GUESS
            evidence = "generic flag-shaped string; unverified"
        out.append(FlagCandidate(value, confidence, chain, evidence))
    return out


def _candidate_key(flag: FlagCandidate) -> tuple[int, int, int]:
    """Sort key: best confidence, then shortest chain, then fewest variant steps."""
    variant_steps = sum(1 for step in flag.chain if step in _VARIANT_STEPS)
    return (-_CONFIDENCE_RANK[flag.confidence], len(flag.chain), variant_steps)


def _is_false_variant(flag: FlagCandidate, cleaner: FlagCandidate,
                      known_prefixes: tuple[str, ...] = ()) -> bool:
    """True if `flag` is a ROT13/reverse-manufactured twin of a cleaner flag.

    Only prunes when the cleaner candidate exists, is at least as confident,
    and needed fewer (or no) ROT13/reverse steps. A lone ROT13-decoded flag
    (a real ROT13 challenge) has no cleaner twin and is always kept.
    """
    if flag.value == cleaner.value:
        return False
    if _CONFIDENCE_RANK[cleaner.confidence] < _CONFIDENCE_RANK[flag.confidence]:
        return False
    flag_tier = _prefix_tier(flag.value, known_prefixes)
    cleaner_tier = _prefix_tier(cleaner.value, known_prefixes)
    if flag_tier > cleaner_tier:
        return False
    # Direct transform twins: SYNT{...} is ROT13 of FLAG{...}; a reversed
    # body is the reverse twin. Prune the lower-tier twin whichever chain
    # produced it (direct SYNT vs ROT13-decoded FLAG included).
    flag_body = flag.value.split("{", 1)[1].rstrip("}")
    cleaner_body = cleaner.value.split("{", 1)[1].rstrip("}")
    is_twin = (codecs.decode(flag.value, "rot_13") == cleaner.value
               or flag_body[::-1] == cleaner_body)
    if is_twin and flag_tier < cleaner_tier:
        return True
    variant_steps = [s for s in flag.chain if s in _VARIANT_STEPS]
    if not variant_steps:
        return False
    cleaner_variants = sum(1 for s in cleaner.chain if s in _VARIANT_STEPS)
    if cleaner_variants >= len(variant_steps):
        return False
    if is_twin:
        return True
    # Unrecognized prefix manufactured by ROT13/reverse while a recognized
    # flag was found through a cleaner chain.
    return (not _recognized_prefix(flag.value, known_prefixes)
            and _recognized_prefix(cleaner.value, known_prefixes))


def dedupe_candidates(
    candidates: Iterable[FlagCandidate],
    known_prefixes: tuple[str, ...] = (),
) -> list[FlagCandidate]:
    """Collapse duplicates across plugins and prune ROT13/reverse variants.

    For the same flag value keep the best confidence, then the shortest
    decode chain. Order follows first appearance of each kept value.
    """
    best: dict[str, FlagCandidate] = {}
    order: list[str] = []
    for flag in candidates:
        current = best.get(flag.value)
        if current is None:
            best[flag.value] = flag
            order.append(flag.value)
        elif _candidate_key(flag) < _candidate_key(current):
            best[flag.value] = flag
    kept = [best[value] for value in order]

    def decoy_twin(flag: FlagCandidate) -> bool:
        # A ROT13/reverse transform of a decoy must not gain confidence.
        for other in kept:
            if other is flag:
                continue
            other_body = other.value.lower().split("{", 1)[1].rstrip("}")
            if not re.match(r"(fake|decoy|example|sample|test_flag)([_-]|$)",
                            other_body):
                continue
            if codecs.decode(flag.value, "rot_13") == other.value:
                return True
            flag_body = flag.value.split("{", 1)[1].rstrip("}")
            other_body = other.value.split("{", 1)[1].rstrip("}")
            if flag_body[::-1] == other_body and flag.chain != other.chain:
                return True
        return False

    def template_twin(flag: FlagCandidate) -> bool:
        # ROT13 of FLAG{password} / call{value:a} is still a placeholder.
        twin = codecs.decode(flag.value, "rot_13")
        return is_template_flag(twin) or is_code_syntax(twin)

    return [flag for flag in kept
            if not template_twin(flag)
            and not decoy_twin(flag)
            and not any(_is_false_variant(flag, other, known_prefixes)
                        for other in kept if other is not flag)]
