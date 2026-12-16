from __future__ import annotations

import re
import struct
import zipfile
from io import BytesIO

from ..adapters import run_adapter
from ..flags import find_flags
from ..intake import entropy, identify
from ..models import Artifact, Confidence, Finding, Hypothesis, RawResult
from ..wordlist import find_wordlist
from .base import BasePlugin

EMBEDDED = [(b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"),
            (b"PK\x03\x04", "ZIP"), (b"%PDF", "PDF"), (b"\x1f\x8b", "gzip"),
            (b"Rar!", "RAR"), (b"7z\xbc\xaf", "7z")]


def strings(data: bytes, min_len: int = 5, cap: int = 200) -> list[str]:
    found = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    return [s.decode() for s in found[:cap]]


def png_text(data: bytes) -> list[str]:
    out: list[str] = []
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if kind in (b"tEXt", b"iTXt", b"zTXt"):
            out.append(chunk.decode(errors="ignore"))
        pos += 12 + length
        if kind == b"IEND":
            break
    return out


def zip_listing(data: bytes) -> list[str]:
    try:
        with zipfile.ZipFile(BytesIO(data)) as zf:
            return [f"{i.filename} ({i.file_size} bytes)" for i in zf.infolist()]
    except zipfile.BadZipFile:
        return []


def pcap_summary(data: bytes) -> str:
    if len(data) < 24:
        return "truncated PCAP"
    magic = data[:4]
    endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    pos, packets = 24, 0
    while pos + 16 <= len(data):
        incl = struct.unpack(endian + "I", data[pos + 8:pos + 12])[0]
        pos += 16 + incl
        packets += 1
        if packets > 1_000_000:
            break
    return f"PCAP linktype={linktype} packets={packets}"


class ForensicsPlugin(BasePlugin):
    name = "forensics"

    def __init__(self, known_prefixes: tuple[str, ...] = ()) -> None:
        self._artifact: Artifact | None = None
        self.known_prefixes = known_prefixes

    def detect(self, artifact: Artifact) -> bool:
        return bool(artifact.content)

    def hypotheses(self, artifact: Artifact) -> list[Hypothesis]:
        self._artifact = artifact
        hyps = [Hypothesis("forensics-triage", self.name, "File triage", "triage")]
        if artifact.path is not None:
            hyps.append(Hypothesis("forensics-tools", self.name,
                                   "External tool adapters", "tools"))
        return hyps

    def run(self, hypothesis: Hypothesis) -> RawResult:
        assert self._artifact is not None
        art = self._artifact
        data = art.content
        if hypothesis.action == "tools":
            assert art.path is not None
            results = [run_adapter(t, art.path) for t in ("exiftool", "binwalk", "steghide")]
            lines = [f"{r['tool']}: available={r['available']} version={r['version']} "
                     f"result={str(r['result'])[:500]}" for r in results]
            return RawResult(hypothesis.id, True, "\n".join(lines), {"tools": results})
        kind = identify(data)
        notes = [f"type={kind}", f"size={len(data)}", f"sha256={art.sha256}",
                 f"entropy={entropy(data):.3f} bits/byte"]
        for magic, label in EMBEDDED:
            offsets = [m.start() for m in re.finditer(re.escape(magic), data)]
            inner = [o for o in offsets if o > 0]
            if inner:
                notes.append(f"embedded {label} signature at offsets {inner[:10]}")
        if kind == "PNG image":
            notes += [f"PNG text chunk: {t}" for t in png_text(data)]
        if kind == "ZIP archive":
            notes += [f"ZIP entry: {e}" for e in zip_listing(data)]
        if kind == "PCAP":
            notes.append(pcap_summary(data))
        strs = strings(data)
        notes.append(f"strings({len(strs)} shown): " + " | ".join(strs[:30]))
        path, builtin = find_wordlist()
        notes.append(f"wordlist: {path if path else f'built-in fallback ({len(builtin)} words)'}")
        flags = find_flags(data.decode(errors="ignore"), (), self.known_prefixes)
        return RawResult(hypothesis.id, True, "\n".join(notes), {"flags": flags})

    def parse(self, raw: RawResult) -> Finding:
        title = "Forensics triage" if raw.hypothesis_id == "forensics-triage" else "Tool adapters"
        return Finding(self.name, title, raw.output, Confidence.LIKELY, raw.output,
                       tuple(raw.data.get("flags", [])))
