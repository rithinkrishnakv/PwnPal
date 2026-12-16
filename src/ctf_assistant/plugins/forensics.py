from __future__ import annotations

import gzip
import re
import struct
import zipfile
from io import BytesIO

from ..adapters import run_adapter
from ..decoders import git_object_body, zlib_decode
from ..flags import find_flags
from ..intake import entropy, identify
from ..models import Artifact, Confidence, Finding, FlagCandidate, Hypothesis, RawResult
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


def _safe_entry_name(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return bool(name) and not name.startswith(("/", "\\")) and ".." not in parts


def carve_archives(data: bytes, known_prefixes: tuple[str, ...] = (),
                   cap_files: int = 50, cap_total: int = 20_000_000,
                   ) -> tuple[list[str], list[FlagCandidate]]:
    """Carve appended ZIP/gzip payloads and scan entry contents in memory.

    Nothing is written to disk. Entry count/total size are capped and
    traversal/symlink entries are refused (same policy as safe_extract_zip).
    """
    notes: list[str] = []
    flags: list[FlagCandidate] = []
    offsets = [m.start() for m in re.finditer(rb"PK\x03\x04", data)]
    for offset in offsets[:5]:
        try:
            with zipfile.ZipFile(BytesIO(data[offset:])) as zf:
                infos = zf.infolist()
                if len(infos) > cap_files:
                    notes.append(f"carved ZIP at {offset}: refused, {len(infos)} entries")
                    continue
                total = 0
                for info in infos:
                    mode = info.external_attr >> 16
                    if not _safe_entry_name(info.filename) or \
                            (mode and (mode & 0o170000) == 0o120000):
                        notes.append(f"carved ZIP at {offset}: refused unsafe "
                                     f"entry {info.filename!r}")
                        continue
                    total += info.file_size
                    if total > cap_total:
                        notes.append(f"carved ZIP at {offset}: size cap hit")
                        break
                    if info.is_dir():
                        continue
                    content = zf.read(info)[:cap_total]
                    notes.append(f"carved ZIP at offset {offset}: entry "
                                 f"{info.filename} ({info.file_size} bytes)")
                    flags += find_flags(content.decode(errors="ignore"),
                                        (f"carve-zip@{offset}", info.filename),
                                        known_prefixes)
            break  # one carved archive; inner PK headers are its entries
        except (zipfile.BadZipFile, RuntimeError, OSError):
            continue
    for match in re.finditer(rb"\x1f\x8b", data):
        offset = match.start()
        if offset == 0:
            continue
        try:
            content = gzip.decompress(data[offset:])[:cap_total]
        except (OSError, EOFError):
            continue
        notes.append(f"carved gzip at offset {offset}: {len(content)} bytes")
        flags += find_flags(content.decode(errors="ignore"),
                            (f"carve-gzip@{offset}",), known_prefixes)
        break
    # Bare zlib stream (git object) at offset 0 or appended.
    for offset in [0] + [m.start() for m in re.finditer(rb"\x78[\x01\x5e\x9c\xda]", data)
                         if m.start() > 0][:5]:
        inflated = zlib_decode(data[offset:])
        if not inflated:
            continue
        git = git_object_body(inflated)
        if git:
            notes.append(f"zlib git {git[0]} object at offset {offset}: "
                         f"{len(git[1])} bytes body")
            flags += find_flags(git[1].decode(errors="ignore"),
                                (f"zlib-git-{git[0]}@{offset}",), known_prefixes)
        else:
            notes.append(f"zlib stream at offset {offset}: {len(inflated)} bytes")
            flags += find_flags(inflated.decode(errors="ignore"),
                                (f"zlib@{offset}",), known_prefixes)
        break
    return notes, flags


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
        carve_notes, carve_flags = carve_archives(data, self.known_prefixes)
        notes += carve_notes
        flags = find_flags(data.decode(errors="ignore"), (), self.known_prefixes)
        flags += carve_flags
        return RawResult(hypothesis.id, True, "\n".join(notes), {"flags": flags})

    def parse(self, raw: RawResult) -> Finding:
        title = "Forensics triage" if raw.hypothesis_id == "forensics-triage" else "Tool adapters"
        return Finding(self.name, title, raw.output, Confidence.LIKELY, raw.output,
                       tuple(raw.data.get("flags", [])))
