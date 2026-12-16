from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from .evidence import EvidenceStore
from .flags import dedupe_candidates, find_flags
from .intake import entropy, identify, unwrap_containers
from .models import Artifact, Confidence, Finding
from .sdk import assisted_next_steps, discover_plugins, learning_note

MODES = ("autonomous", "assisted", "learning")

_CRYPTO_KEYWORDS = (
    "rsa", "modulus", "cipher", "vigenere", "caesar", "rot13", "xor",
    "encrypt", "decrypt", "ciphertext", "md5", "sha-1", "sha-256", "sha256",
    "aes", "ecb", "common modulus",
    "hash", "private key", "public exponent", "begin rsa", "begin private",
)
_INTEL_SIGNALS = (
    "pragma solidity", "solidity", "tx.origin", "msg.sender", "osint",
    "delegatecall", "pickle", "prompt injection", "geolocate", "0x",
)
# Short hardware tokens need word boundaries: "uart" hides in "Quarterly".
_INTEL_WORD_SIGNALS = ("uart", "spi", "i2c", "jtag", "baud", "swd", "gpio")


def _crypto_signal(text: str) -> bool:
    """Encoded/crypto-looking content, as opposed to plain prose.

    Plain text alone is not a crypto signal: Solidity, OSINT notes and web
    source are all text too, and scoring them crypto=0.8 buried the real
    category (Kali test, 16 Dec 2026).
    """
    stripped = text.strip()
    if any(word in text.lower() for word in _CRYPTO_KEYWORDS):
        return True
    if "%" in stripped and re.search(r"%[0-9a-f]{2}", stripped):
        return True
    for token in re.split(r"\s+", stripped):
        token = token.strip("\"'`,;()[]<>")
        if len(token) < 16:
            continue
        if re.fullmatch(r"[0-9a-fA-F]+", token) and len(token) % 2 == 0:
            return True  # hex blob / hash
        if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", token) and len(token) % 4 == 0 \
                and any(c.isdigit() for c in token) and any(c.isupper() for c in token) \
                and any(c.islower() for c in token):
            return True  # base64-shaped token
        if re.fullmatch(r"[A-Z2-7]+={0,6}", token) and len(token) % 8 == 0:
            return True  # base32-shaped token
        if token.startswith("eyJ") and token.count(".") >= 2:
            return True  # JWT
    return False


def classify(artifact: Artifact) -> dict[str, float]:
    kind = identify(artifact.content)
    raw_text = artifact.content[:200_000].decode(errors="ignore")
    text = raw_text.lower()
    scores = {"crypto": 0.3, "forensics": 0.3, "web": 0.1, "reverse": 0.1, "intel": 0.1}
    if kind == "text" and _crypto_signal(raw_text):
        scores["crypto"] = 0.8
    if kind != "text":
        scores["forensics"] = 0.9
    if entropy(artifact.content) > 7.5:
        scores["crypto"] = max(scores["crypto"], 0.6)
    if any(s in text for s in ("<html", "<form", "fetch(", "flask", "express",
                               "<?php", "<?=", "$_get", "$_post", "$_request",
                               "mysqli_query", "wordpress", "django", "laravel")):
        scores["web"] = 0.9
    if artifact.name.lower().endswith((".php", ".html", ".htm", ".js")):
        scores["web"] = max(scores["web"], 0.8)
    if re.search(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.", raw_text):
        scores["web"] = max(scores["web"], 0.8)  # JWT shape
    if re.search(r"-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}", raw_text):
        scores["intel"] = max(scores["intel"], 0.8)  # coordinate pair
    if re.search(r"\d{1,3}\s*°\s*\d{1,2}", raw_text):
        scores["intel"] = max(scores["intel"], 0.8)  # DMS coordinates
    if artifact.content.startswith((b"\x7fELF", b"MZ")):
        scores["reverse"] = 0.95
    if any(s in text for s in _INTEL_SIGNALS) or any(
            re.search(rf"\b{s}\b", text) for s in _INTEL_WORD_SIGNALS):
        scores["intel"] = 0.8
    return scores


def _dedupe_findings(findings: list[Finding],
                       known_prefixes: tuple[str, ...]) -> list[Finding]:
    """Keep each flag candidate once, under the first finding that reported
    the winning (best-confidence, shortest-chain) copy."""
    kept = sorted(dedupe_candidates(
        (flag for finding in findings for flag in finding.flags), known_prefixes),
        key=lambda f: (0 if f.confidence.value == "LIKELY" else 1,
                       len(f.chain)))[:20]
    remaining = list(kept)
    deduped: list[Finding] = []
    for finding in findings:
        flags = []
        for flag in finding.flags:
            if flag in remaining:
                remaining.remove(flag)
                flags.append(flag)
        deduped.append(replace(finding, flags=tuple(flags)))
    return deduped


def analyze(artifact: Artifact, challenge: str = "challenge", points: int | None = None,
            known_prefixes: tuple[str, ...] = (),
            db_path: Path | None = None,
            mode: str = "assisted") -> tuple[list[Finding], str]:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    plugins = discover_plugins(known_prefixes)
    findings: list[Finding] = []

    def run_plugins(art: Artifact, chain: tuple[str, ...] = ()) -> list[Finding]:
        out: list[Finding] = []
        for plugin in plugins:
            if not plugin.detect(art):
                continue
            for hypothesis in plugin.hypotheses(art):
                finding = plugin.parse(plugin.run(hypothesis))
                if chain:
                    # Member findings keep their container provenance in
                    # detail and in every flag chain.
                    finding = replace(
                        finding,
                        detail=f"[{' > '.join(chain)}] {finding.detail}",
                        flags=tuple(replace(f, chain=chain + f.chain)
                                    for f in finding.flags))
                out.append(finding)
        return out

    findings += run_plugins(artifact)
    # Generic recursive container unwrapping: every member (zip/tar/
    # gzip/zlib/bz2/xz, nested any order, appended archives carved) is
    # re-fed through the same classify/plugin pipeline as the root, so
    # nested-container challenges close as a class, not per format.
    members, unwrap_notes = unwrap_containers(artifact.content)
    if members or unwrap_notes:
        unwrap_lines = [(f"unwrapped {len(members)} member(s) recursively "
                         "(depth/count/size/ratio bounded, "
                         "traversal/symlink-safe)")]
        for member in members[:50]:
            member_scores = classify(Artifact(member.name, member.data))
            member_top = max(member_scores, key=lambda k: member_scores[k])
            unwrap_lines.append(f"{' > '.join(member.chain)}: {len(member.data)} bytes, "
                         f"type={identify(member.data)}, top={member_top}")
        unwrap_lines += unwrap_notes
        findings.append(Finding("forensics", "Container unwrapping",
                                "\n".join(unwrap_lines), Confidence.LIKELY,
                                "\n".join(unwrap_lines)))
        for member in members[:50]:
            if len(member.data) > 5_000_000:
                continue
            findings += run_plugins(
                Artifact(member.name, member.data, source="container"),
                member.chain)
    # Promote flags that only appear inside finding detail/evidence
    # (decoded JWT claims, carved entries, strings) into candidates.
    promoted: list[Finding] = []
    # Values already reported by any plugin keep their declared provenance:
    # a constructed flag echoed in a note ("constructed from template +
    # coordinates: FLAG{...}") must not be re-promoted as an observed
    # literal at LIKELY.
    reported = {x.value for finding in findings for x in finding.flags}
    for finding in findings:
        extra = [f for f in find_flags(finding.detail + "\n" + finding.evidence,
                                       ("evidence",), known_prefixes)
                 if f.value not in reported]
        promoted.append(replace(finding, flags=finding.flags + tuple(extra))
                        if extra else finding)
    findings = _dedupe_findings(promoted, known_prefixes)
    if db_path:
        store = EvidenceStore(db_path)
        for finding in findings:
            store.append(challenge, artifact.sha256, finding)
        store.close()
    scores = classify(artifact)
    top = [c for c, s in sorted(scores.items(), key=lambda kv: -kv[1]) if s >= 0.8]
    header = f"# {challenge}" + (f" ({points} pts)" if points else "")
    lines = [header, "",
             (f"Artifact: `{artifact.name}` sha256=`{artifact.sha256}` "
              f"type={identify(artifact.content)} mode={mode}"),
             f"Classification: {scores}", "",
             ("Flag candidates below are labelled; nothing is CONFIRMED until a "
              "checker/CTFd accepts it."), ""]
    by_plugin = {p.name: p for p in plugins}
    for finding in findings:
        lines += [by_plugin[finding.plugin].report(finding), ""]
    if mode == "assisted":
        lines += ["## Next steps", *[f"- {s}" for s in assisted_next_steps(top)], ""]
    elif mode == "learning":
        lines += ["## Learning notes",
                  *[f"- **{c}**: {learning_note(c)}" for c in top], ""]
    else:
        lines += ["## Autonomous note",
                  "Autonomous mode investigates only; it never submits flags.", ""]
    return findings, "\n".join(lines)
