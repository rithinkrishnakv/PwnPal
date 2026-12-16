from __future__ import annotations

import codecs
import math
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


# Placeholder body shapes: WORD1WORD2, part1_part2, TOKEN, TEXT_HERE,
# XXXX, AAAA, <...>, your_flag_here ... A real flag body can be all-caps
# (FLAG{MORSECODE}), so caps alone is not a placeholder signal — the
# placeholder *vocabulary* (word/part/segment/token/text/value + optional
# numbering, repeated) is.
_PLACEHOLDER_RE = re.compile(
    r"^(?:word|part|segment|token|text|value|name)\d+"
    r"(?:[_-]?(?:word|part|segment|token|text|value|name)\d+)*$"
    r"|^(?:word|part|segment)(?:[_-]?(?:word|part|segment|one|two|three))*$"
    r"|^(?:your|insert|example|sample|placeholder|redacted)"
    r"(?:[_-][a-z0-9]+)*$"
    r"|^[a-z0-9]+(?:[_-][a-z0-9]+)*[_-]here$")


def is_template_flag(value: str) -> bool:
    """Placeholder like FLAG{password} / FLAG{WORD1WORD2} from a description.

    A wrap/format instruction in the challenge text is not a flag; emitting
    it as a candidate (blind set #3 did, at LIKELY) breaks label honesty.
    """
    if "{" not in value:
        return False
    body = value.split("{", 1)[1].rstrip("}").lower()
    return (body in TEMPLATE_BODIES
            or body.startswith(("your_", "insert_", "<"))
            or "..." in body or body.strip("x._-") == ""
            or bool(_PLACEHOLDER_RE.match(body))
            or bool(re.fullmatch(r"(.)\1{2,}", body)))


def is_code_syntax(value: str) -> bool:
    return value.split("{", 1)[0].lower() in CODE_PREFIXES


ORIGINS = ("literal", "constructed", "weak-solve")


def score_flag(value: str, origin: str = "literal",
               known_prefixes: tuple[str, ...] = (),
               ) -> tuple[Confidence, str] | None:
    """THE confidence decision for every flag candidate, all plugins.

    Returns None for template placeholders / code syntax (suppressed
    entirely). Architectural rule (V6.3): only an exact decoded/observed
    literal may be LIKELY. Anything assembled from parts — wrap template
    + decoded words, format template + cracked password / coordinates —
    or produced by a thin-margin solver is GUESS, however plausible,
    because the assembled string itself was never observed. Decoders and
    plugins must not score their own output; they declare provenance
    (`origin`) and this function decides.
    """
    if origin not in ORIGINS:
        raise ValueError(f"unknown flag origin {origin!r}")
    if is_template_flag(value) or is_code_syntax(value):
        return None
    prefix = value.split("{", 1)[0]
    body = value.lower().split("{", 1)[1].rstrip("}")
    if re.match(r"(fake|decoy|example|sample|test_flag|not_the_flag)([_-]|$)",
                body) or "fake_flag" in body or "decoy_flag" in body:
        return (Confidence.GUESS,
                "decoy-like wording; do not submit without verification")
    if origin == "constructed":
        return (Confidence.GUESS,
                ("constructed from parts (template + recovered value); the "
                 "assembled string was never observed verbatim, so GUESS "
                 "until a checker accepts it"))
    if origin == "weak-solve":
        return (Confidence.GUESS,
                ("solver key-column margin thin; the flag may be a "
                 "character off, downgraded to GUESS"))
    if known_prefixes and prefix in known_prefixes:
        return (Confidence.LIKELY,
                (f"matches known prefix {prefix}; still unverified until "
                 "checker/CTFd accepts"))
    if prefix.lower() in _KNOWN_PREFIXES:
        return (Confidence.LIKELY,
                "known-prefix flag-shaped string in evidence; unverified")
    if prefix.isupper():
        # Unknown ALL-CAPS prefix (ciphertext, code) over-promised as
        # LIKELY in the blind test; keep it visible but as GUESS.
        return Confidence.GUESS, "unknown-prefix flag-shaped string; unverified"
    return Confidence.GUESS, "generic flag-shaped string; unverified"


def make_flag(value: str, chain: tuple[str, ...] = (),
              origin: str = "literal",
              known_prefixes: tuple[str, ...] = (),
              evidence: str = "") -> FlagCandidate | None:
    """Build a candidate through central scoring; None = suppressed."""
    scored = score_flag(value, origin, known_prefixes)
    if scored is None:
        return None
    confidence, why = scored
    return FlagCandidate(value, confidence, chain,
                         f"{evidence}; {why}" if evidence else why, origin)


def rescore(flag: FlagCandidate, origin: str | None = None,
            known_prefixes: tuple[str, ...] = ()) -> FlagCandidate | None:
    """Re-run central scoring on an existing candidate (final gate).

    Used by dedupe so even a third-party plugin that hand-builds a
    LIKELY constructed/weak/template candidate cannot leak it through.
    """
    scored = score_flag(flag.value, origin or flag.origin, known_prefixes)
    if scored is None:
        return None
    confidence, why = scored
    if confidence is flag.confidence and (origin is None or origin == flag.origin):
        return flag
    evidence = f"{flag.evidence}; {why}" if flag.evidence else why
    return FlagCandidate(flag.value, confidence, flag.chain, evidence,
                         origin or flag.origin)


def find_flags(
    text: str,
    chain: tuple[str, ...] = (),
    known_prefixes: tuple[str, ...] = (),
    origin: str = "literal",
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
        candidate = make_flag(value, chain, origin, known_prefixes)
        if candidate is not None:
            out.append(candidate)
    return out


def _candidate_key(flag: FlagCandidate) -> tuple[int, int, int, int]:
    """Sort key: best confidence, literal before constructed, shortest chain."""
    variant_steps = sum(1 for step in flag.chain if step in _VARIANT_STEPS)
    return (-_CONFIDENCE_RANK[flag.confidence],
            0 if flag.origin == "literal" else 1,
            len(flag.chain), variant_steps)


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
    # Caesar/affine/ROT47 twin: ciphertext flag-shape (MSHN{...}) whose
    # decode is the cleaner known-prefix flag. Prune the ciphertext,
    # keep the solve — whichever decoder family produced it.
    if flag_tier < cleaner_tier and len(flag.value) == len(cleaner.value):
        def shifted(value: str, shift: int) -> str:
            return "".join(
                chr((ord(c) - (65 if c.isupper() else 97) - shift) % 26
                    + (65 if c.isupper() else 97)) if c.isalpha() else c
                for c in value)
        if any(shifted(flag.value, shift) == cleaner.value
               for shift in range(1, 26)):
            return True
        def affine(value: str, a: int, b: int) -> str:
            a_inv = pow(a, -1, 26)
            return "".join(
                chr(a_inv * (ord(c) - (65 if c.isupper() else 97) - b) % 26
                    + (65 if c.isupper() else 97)) if c.isalpha() else c
                for c in value)
        if any(affine(flag.value, a, b) == cleaner.value
               for a in range(1, 26) if math.gcd(a, 26) == 1
               for b in range(26)):
            return True
        rot47 = "".join(
            chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c
            for c in flag.value)
        if rot47 == cleaner.value:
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
    for raw_flag in candidates:
        # Final architectural gate: every candidate, from any plugin or
        # decoder, is re-scored centrally before it can be reported.
        flag = rescore(raw_flag, known_prefixes=known_prefixes)
        if flag is None:
            continue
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
        # ROT13/Caesar of FLAG{password} / FLAG{WORD1WORD2} is still a
        # placeholder, whichever decoder family manufactured it.
        def shifted(value: str, shift: int) -> str:
            return "".join(
                chr((ord(c) - (65 if c.isupper() else 97) - shift) % 26
                    + (65 if c.isupper() else 97)) if c.isalpha() else c
                for c in value)
        if any(is_template_flag(shifted(flag.value, shift))
               or is_code_syntax(shifted(flag.value, shift))
               for shift in range(26)):
            return True
        # Affine of a template is still a placeholder.
        def affine(value: str, a: int, b: int) -> str:
            return "".join(
                chr(a * (ord(c) - (65 if c.isupper() else 97)) % 26
                    + b + (65 if c.isupper() else 97)) if c.isalpha() else c
                for c in value)
        return any(is_template_flag(affine(flag.value, a, b))
                   for a in range(1, 26) if math.gcd(a, 26) == 1
                   for b in range(26))

    return [flag for flag in kept
            if not template_twin(flag)
            and not decoy_twin(flag)
            and not any(_is_false_variant(flag, other, known_prefixes)
                        for other in kept if other is not flag)]
