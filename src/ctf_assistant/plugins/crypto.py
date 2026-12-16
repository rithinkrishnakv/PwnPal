from __future__ import annotations

import re
import shutil

from ..decoders import crack_hashes, decoder_chain, ecb_notes, hash_identify, index_of_coincidence
from ..flags import find_flags, make_flag
from ..models import Artifact, Confidence, Finding, Hypothesis, RawResult
from ..rsa_checks import rsa_findings
from .base import BasePlugin


class CryptoPlugin(BasePlugin):
    name = "crypto"

    def __init__(self, known_prefixes: tuple[str, ...] = ()) -> None:
        self._artifact: Artifact | None = None
        self.known_prefixes = known_prefixes

    def detect(self, artifact: Artifact) -> bool:
        return bool(artifact.content.strip())

    def hypotheses(self, artifact: Artifact) -> list[Hypothesis]:
        self._artifact = artifact
        return [
            Hypothesis("crypto-chain", self.name, "Bounded decoder chaining", "chain"),
            Hypothesis("crypto-rsa", self.name, "RSA weak-parameter checks", "rsa"),
            Hypothesis("crypto-hash", self.name, "Hash / Vigenere hints", "hints"),
        ]

    def run(self, hypothesis: Hypothesis) -> RawResult:
        assert self._artifact is not None
        data = self._artifact.content
        text = data.decode(errors="ignore")
        if hypothesis.action == "chain":
            flags, nodes = decoder_chain(data, known_prefixes=self.known_prefixes)
            return RawResult(hypothesis.id, True, f"visited {len(nodes)} decode nodes",
                             {"flags": flags, "nodes": len(nodes)})
        if hypothesis.action == "rsa":
            notes = rsa_findings(text)
            tool = shutil.which("RsaCtfTool") or shutil.which("rsactftool")
            notes.append(f"RsaCtfTool: {'found at ' + tool if tool else 'not installed (optional)'}")
            rsa_flags = find_flags("\n".join(notes), ("rsa-solve",),
                                   self.known_prefixes)
            return RawResult(hypothesis.id, True, "\n".join(notes),
                             {"notes": notes, "flags": rsa_flags})
        hashes = hash_identify(text)
        ic = index_of_coincidence(text)
        notes = []
        hash_flags = []
        if hashes:
            notes.append(f"hash length matches: {', '.join(hashes)}")
        for cracked in crack_hashes(text):
            notes.append(f"{cracked['algo']} cracked: {cracked['digest']} -> "
                         f"{cracked['password']!r} (wordlist)")
            # Only construct a flag when the challenge states the format,
            # e.g. a FLAG{password} template; otherwise report the password.
            template = re.search(r"([A-Za-z][A-Za-z0-9_]*)\{password\}", text)
            if template:
                value = f"{template.group(1)}{{{cracked['password']}}}"
                candidate = make_flag(
                    value, (f"hash-crack:{cracked['algo']}",),
                    origin="constructed",
                    evidence="password recovered by wordlist crack; "
                             "format from challenge")
                if candidate is not None:
                    hash_flags.append(candidate)
        notes += ecb_notes(text)
        lower = text.lower()
        if "cbc" in lower and "padding" in lower and any(
                w in lower for w in ("oracle", "padding ok", "padding error",
                                     "valid padding", "invalid padding")):
            notes.append("AES-CBC padding-oracle hypothesis: server leaks "
                         "padding validity; decrypt byte-by-byte via crafted "
                         "IV/previous-block (hypothesis only, no key needed)")
        # Hex labelled iv=/ciphertext=/ct= is cipher material, not a hash.
        labelled = {m.group(1).lower() for m in re.finditer(
            r"\b(?:iv|ciphertext|ct|nonce|salt)\s*[:=]\s*([0-9a-fA-F]+)", text)}
        notes += [f"hash in text: {m}" for m in
                  sorted({m for m in re.findall(
                      r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b"
                      r"|\b[0-9a-fA-F]{64}\b", text)
                      if m.lower() not in labelled})[:5]]
        if len(text) > 50:
            notes.append(f"index of coincidence={ic:.4f} "
                         f"({'monoalphabetic-like' if ic > 0.06 else 'polyalphabetic/Vigenere-like'})")
        return RawResult(hypothesis.id, True, "\n".join(notes),
                         {"notes": notes, "flags": hash_flags})

    def parse(self, raw: RawResult) -> Finding:
        flags = tuple(raw.data.get("flags", []))
        title = {
            "crypto-chain": "Decoder-chain analysis",
            "crypto-rsa": "RSA checks",
            "crypto-hash": "Hash / cipher hints",
        }.get(raw.hypothesis_id, raw.hypothesis_id)
        detail = raw.output or "No result."
        if flags:
            detail += "\nFlag candidates are unverified until a checker/CTFd accepts them."
        return Finding(self.name, title, detail, Confidence.LIKELY, raw.output, flags)
