from __future__ import annotations

import re

from ..flags import find_flags, make_flag
from ..models import Artifact, Confidence, Finding, Hypothesis, RawResult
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


_DMS_COMPONENT = re.compile(
    r"(?P<deg>\d{1,3})\s*(?:°|deg(?:rees)?\.?)\s*"
    r"(?P<min>\d{1,2}(?:\.\d+)?)\s*(?:'|′|min(?:utes)?\.?)?\s*"
    r"(?:(?P<sec>\d{1,2}(?:\.\d+)?)\s*(?:\"|″|sec(?:onds)?\.?)?)?\s*"
    r"(?P<hemi>[NSEW])\b")


def parse_dms_coordinates(text: str) -> list[tuple[float, float]]:
    """DMS pairs like 10°31'12.0\"N 76°13'48.0\"E -> decimal (lat, lon).

    Also accepts unicode primes, `deg` wording, and decimal-minutes
    (10°31.2'N). S/W hemispheres are negative; minutes/seconds >= 60
    and out-of-range latitudes/longitudes are rejected.
    """
    components: list[tuple[float, str]] = []
    for match in _DMS_COMPONENT.finditer(text):
        deg = int(match.group("deg"))
        minutes = float(match.group("min"))
        seconds = float(match.group("sec") or 0)
        hemi = match.group("hemi")
        if minutes >= 60 or seconds >= 60:
            continue
        value = deg + minutes / 60 + seconds / 3600
        if hemi in "SW":
            value = -value
        if hemi in "NS" and abs(value) > 90:
            continue
        if hemi in "EW" and abs(value) > 180:
            continue
        components.append((round(value, 10), hemi))
    pairs: list[tuple[float, float]] = []
    pending_lat: float | None = None
    for value, hemi in components:
        if hemi in "NS":
            pending_lat = value
        elif pending_lat is not None:
            pairs.append((pending_lat, value))
            pending_lat = None
    return pairs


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
        if label == "handle":
            # Code decorators (@app.route) are not OSINT handles, and
            # neither is an @ glued inside an encoded token (ROT47
            # ciphertext manufactured "@E0C"): a real handle starts at
            # a word boundary, preceded by space/quote/start.
            found = sorted({
                m.group(0) for m in re.finditer(pattern, text)
                if text[m.end():m.end() + 1] not in (".", "(")
                and (m.start() == 0
                     or text[m.start() - 1] in " \t\n\"'([{<>:")})[:15]
        else:
            found = sorted(set(re.findall(pattern, text)))[:15]
        if found:
            notes.append(f"OSINT {label}: {found} (public-source verify; no facial "
                         "recognition/doxxing)")
    dms = parse_dms_coordinates(text)
    if dms:
        rendered = [(round(lat, 5), round(lon, 5)) for lat, lon in dms]
        notes.append(f"OSINT DMS coordinates: {rendered} decimal degrees "
                     "(public-source verify; no facial recognition/doxxing)")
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
    hw = [k for k in HARDWARE
          if re.search(rf"\b{re.escape(k)}\b", lower)]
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
        template = re.search(r"([A-Za-z][A-Za-z0-9_]*)\{lat([,_])lon\}", text)
        coords = re.search(r"(-?\d{1,3}\.\d{4,})\s*,\s*(-?\d{1,3}\.\d{4,})", text)
        if template and coords:
            sep = template.group(2)
            value = f"{template.group(1)}{{{coords.group(1)}{sep}{coords.group(2)}}}"
            candidate = make_flag(
                value, ("osint-coords",), origin="constructed",
                evidence="coordinates extracted; format from challenge template")
            if candidate is not None:
                flags.append(candidate)
            notes.append(f"constructed from template + coordinates: {value}")
        elif template:
            dms = parse_dms_coordinates(text)
            if dms:
                stated = re.search(r"(\d)\s*decimal places", text.lower())
                places = int(stated.group(1)) if stated else 5
                lat, lon = dms[0]
                sep = template.group(2)
                value = (f"{template.group(1)}{{{lat:.{places}f}{sep}"
                         f"{lon:.{places}f}}}")
                candidate = make_flag(
                    value, ("osint-dms-coords",), origin="constructed",
                    evidence="DMS coordinates converted to decimal; format "
                             "and precision from challenge template")
                if candidate is not None:
                    flags.append(candidate)
                notes.append(f"constructed from template + DMS coordinates: {value}")
        return RawResult(hypothesis.id, True, "\n".join(notes) or "no intel signals",
                         {"flags": flags, "notes": notes})

    def parse(self, raw: RawResult) -> Finding:
        return Finding(self.name, "OSINT/blockchain/AI/hardware hints", raw.output,
                       Confidence.LIKELY, raw.output,
                       tuple(raw.data.get("flags", [])))
