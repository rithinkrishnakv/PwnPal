from __future__ import annotations

import re

from ..flags import find_flags
from ..models import Artifact, Confidence, Finding, FlagCandidate, Hypothesis, RawResult
from .base import BasePlugin

SOLIDITY: list[tuple[str, str]] = [
    (r"\.call\s*\{[^}]*value", "external call with value -> reentrancy hypothesis (CEI order?)"),
    (r"tx\.origin", "tx.origin auth -> phishing/auth-bypass hypothesis"),
    (r"delegatecall", "delegatecall -> storage-collision/proxy hypothesis"),
    (r"selfdestruct|suicide\(", "selfdestruct -> force-send / kill hypothesis"),
    (r"block\.timestamp|blockhash|block\.number", "block-derived randomness -> predictability hypothesis"),
    (r"unchecked\s*\{", "unchecked math -> overflow hypothesis (pre-0.8 style)"),
    (r"onlyOwner|msg\.sender\s*==\s*owner", "owner gate -> check initialization/front-running"),
]
HARDWARE = ("uart", "spi", "i2c", "jtag", "swd", "baud", "logic analyzer", "saleae",
            "firmware", "bootloader", "gpio", "eeprom", "flashrom", "openocd")
AI_ML = ("prompt injection", "system prompt", "jailbreak", "pickle", "torch.load",
         "model", "dataset", "adversarial", "embedding", "tokenizer", "onnx", "safetensors")


def intel_notes(text: str, name: str = "") -> list[str]:
    notes: list[str] = []
    lower = text.lower()
    # OSINT: public artifacts only; no facial recognition, no doxxing.
    for label, pattern in (
        ("URL", r"https?://[^\s\"'<>]+"),
        ("domain", r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|dev|xyz|in|me|gg)\b"),
        ("email-shaped", r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
        ("coordinates", r"-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}"),
        ("handle", r"@[A-Za-z0-9_]{3,30}\b"),
    ):
        found = sorted(set(re.findall(pattern, text)))[:15]
        if found:
            notes.append(f"OSINT {label}: {found} (public-source verify; no facial "
                         "recognition/doxxing)")
    if any(k in lower for k in ("osint", "geolocat", "street view", "whois", "wayback")):
        notes.append("OSINT checklist: reverse-image (landmarks/text, not faces), "
                     "EXIF, Wayback, cert transparency, DNS history, map/street-view "
                     "clue matching, username reuse on public profiles")
    # Blockchain
    eth = sorted(set(re.findall(r"\b0x[0-9a-fA-F]{40}\b", text)))
    if eth:
        notes.append(f"Ethereum-style addresses: {eth} (format only; verify on explorer "
                     "for the challenge chain, read-only)")
    btc = sorted(set(re.findall(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b", text)))
    if btc:
        notes.append(f"Bitcoin-style addresses: {btc} (format only)")
    for pattern, hint in SOLIDITY:
        if re.search(pattern, text):
            notes.append(f"Solidity: {hint}")
    if "pragma solidity" in lower or name.endswith(".sol"):
        notes.append("Solidity checklist: access control, reentrancy, oracle/price, "
                     "approval/allowance, initializer, upgrade proxy, signature replay")
    # AI/ML
    hits = [k for k in AI_ML if k in lower]
    if hits:
        notes.append(f"AI/ML signals {hits}: check prompt boundaries, tool/function "
                     "calling scope, training-data leakage, model-file safety "
                     "(pickle = code exec, never load untrusted), adversarial inputs")
    if name.endswith((".pkl", ".pickle", ".pt", ".pth")):
        notes.append("Pickle/torch artifact: DO NOT load; inspect statically/sandbox only")
    # Hardware / IoT / media
    hw = [k for k in HARDWARE if k in lower]
    if hw:
        notes.append(f"Hardware signals {hw}: identify interface/voltage/baud, "
                     "capture with logic analyzer, dump firmware read-only, "
                     "binwalk/strings, check debug console creds in docs")
    if name.lower().endswith((".wav", ".mp3", ".mp4", ".mov", ".png", ".jpg", ".jpeg")):
        notes.append("Media: spectrogram (audio), frame extraction (video), "
                     "LSB/stego, metadata, appended archives")
    return notes


class IntelPlugin(BasePlugin):
    """V4: OSINT / blockchain / AI-ML / hardware hint module."""

    name = "intel"

    def __init__(self, known_prefixes: tuple[str, ...] = ()) -> None:
        self._artifact: Artifact | None = None
        self.known_prefixes = known_prefixes

    def detect(self, artifact: Artifact) -> bool:
        text = artifact.content[:200_000].decode(errors="ignore")
        return bool(intel_notes(text, artifact.name))

    def hypotheses(self, artifact: Artifact) -> list[Hypothesis]:
        self._artifact = artifact
        return [Hypothesis("intel-hints", self.name,
                           "OSINT/blockchain/AI-ML/hardware hints", "hints")]

    def run(self, hypothesis: Hypothesis) -> RawResult:
        assert self._artifact is not None
        text = self._artifact.content.decode(errors="ignore")
        notes = intel_notes(text, self._artifact.name)
        flags = find_flags(text, (), self.known_prefixes)
        template = re.search(r"([A-Za-z][A-Za-z0-9_]*)\{lat,lon\}", text)
        coords = re.search(r"(-?\d{1,3}\.\d{4,})\s*,\s*(-?\d{1,3}\.\d{4,})", text)
        if template and coords:
            value = f"{template.group(1)}{{{coords.group(1)},{coords.group(2)}}}"
            flags.append(FlagCandidate(
                value, Confidence.LIKELY, ("osint-coords",),
                "coordinates extracted; format from challenge template"))
            notes.append(f"constructed from template + coordinates: {value}")
        return RawResult(hypothesis.id, True, "\n".join(notes) or "no intel signals",
                         {"flags": flags, "notes": notes})

    def parse(self, raw: RawResult) -> Finding:
        return Finding(self.name, "OSINT/blockchain/AI/hardware hints", raw.output,
                       Confidence.LIKELY, raw.output,
                       tuple(raw.data.get("flags", [])))
