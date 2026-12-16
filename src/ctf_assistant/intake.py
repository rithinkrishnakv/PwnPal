from __future__ import annotations

import math
import zipfile
from collections import Counter
from pathlib import Path

from .models import Artifact

MAX_FILE = 50 * 1024 * 1024
MAX_ZIP_FILES = 1000
MAX_ZIP_TOTAL = 200 * 1024 * 1024

MAGICS: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"), (b"PK\x03\x04", "ZIP archive"),
    (b"%PDF", "PDF"), (b"\x7fELF", "ELF executable (never auto-run)"),
    (b"MZ", "PE executable (never auto-run)"), (b"RIFF", "RIFF/WAV"),
    (b"\xd4\xc3\xb2\xa1", "PCAP"), (b"\xa1\xb2\xc3\xd4", "PCAP"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG"), (b"\x1f\x8b", "gzip"),
    (b"SQLite format 3\x00", "SQLite database"),
]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    return -sum((c / len(data)) * math.log2(c / len(data)) for c in counts.values())


def identify(data: bytes) -> str:
    if len(data) >= 2 and data[0] == 0x78 and (data[0] * 256 + data[1]) % 31 == 0:
        return "zlib stream (git object?)"
    for magic, label in MAGICS:
        if data.startswith(magic):
            return label
    try:
        data.decode()
        return "text"
    except UnicodeDecodeError:
        return "binary"


def load_artifact(value: str) -> Artifact:
    path = Path(value)
    if path.is_file():
        if path.stat().st_size > MAX_FILE:
            raise ValueError(f"file exceeds {MAX_FILE} byte cap")
        return Artifact(path.name, path.read_bytes(), path=path, source="file")
    return Artifact("inline-text", text=value, source="text")


def safe_extract_zip(path: Path, dest: Path) -> list[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    extracted: list[Path] = []
    total = 0
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_FILES:
            raise ValueError("too many files in ZIP")
        for info in infos:
            total += info.file_size
            if total > MAX_ZIP_TOTAL:
                raise ValueError("ZIP expands beyond cap")
            # Reject absolute paths, traversal, and symlinks (zip-slip guard).
            mode = info.external_attr >> 16
            if info.filename.startswith(("/", "\\")) or ".." in Path(info.filename).parts:
                raise ValueError(f"unsafe ZIP entry: {info.filename}")
            if mode and (mode & 0o170000) == 0o120000:
                raise ValueError(f"symlink ZIP entry refused: {info.filename}")
            target = (root / info.filename).resolve()
            if root not in target.parents and target != root:
                raise ValueError(f"unsafe ZIP entry: {info.filename}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))
            extracted.append(target)
    return extracted
