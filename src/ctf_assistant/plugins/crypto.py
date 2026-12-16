from __future__ import annotations

import shutil

from ..decoders import decoder_chain, hash_identify, index_of_coincidence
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
            return RawResult(hypothesis.id, True, "\n".join(notes), {"notes": notes})
        hashes = hash_identify(text)
        ic = index_of_coincidence(text)
        notes = []
        if hashes:
            notes.append(f"hash length matches: {', '.join(hashes)}")
        if len(text) > 50:
            notes.append(f"index of coincidence={ic:.4f} "
                         f"({'monoalphabetic-like' if ic > 0.06 else 'polyalphabetic/Vigenere-like'})")
        return RawResult(hypothesis.id, True, "\n".join(notes), {"notes": notes})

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
