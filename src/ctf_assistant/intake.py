from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import math
import re
import tarfile
import zipfile
import zlib
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
    (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"),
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
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar archive"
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


# ---------------------------------------------------------------------------
# Generic recursive container unwrapping (V6.4)
#
# One mechanism for every container shape — zip, tar, tar.gz, gzip, zlib,
# bz2, xz/lzma, nested in any order — instead of a hand-written walker per
# format. Members are returned flattened with their full chain; the engine
# re-feeds each member through the same classify/plugin pipeline as a root
# artifact, and the decoder chain unwraps container nodes the same way.
# Everything is in-memory and bounded: depth, member count, per-member and
# total expanded size, and expansion ratio (zip-bomb guard). Traversal,
# absolute, symlink/hardlink and device entries are refused, never read.
# ---------------------------------------------------------------------------

MAX_UNWRAP_DEPTH = 6
MAX_UNWRAP_MEMBERS = 200
MAX_UNWRAP_TOTAL = 64 * 1024 * 1024
MAX_UNWRAP_MEMBER = 20 * 1024 * 1024
MAX_EXPANSION_RATIO = 100


@dataclass(frozen=True)
class UnwrappedMember:
    name: str
    data: bytes
    chain: tuple[str, ...]


def _safe_member_name(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return bool(name) and not name.startswith(("/", "\\")) and ".." not in parts \
        and not re.match(r"^[A-Za-z]:", name)


class _Budget:
    def __init__(self, max_members: int, max_total: int, max_member: int) -> None:
        self.max_members = max_members
        self.max_total = max_total
        self.max_member = max_member
        self.members = 0
        self.total = 0
        self.notes: list[str] = []

    def admit(self, name: str, size: int, source_size: int, chain: tuple[str, ...]) -> bool:
        label = ">".join(chain) or "root"
        if self.members >= self.max_members:
            self.notes.append(f"unwrap {label}: member-count cap "
                              f"({self.max_members}) hit; {name!r} skipped")
            return False
        if size > self.max_member:
            self.notes.append(f"unwrap {label}: member {name!r} is {size} bytes, "
                              f"over per-member cap {self.max_member}; skipped")
            return False
        if self.total + size > self.max_total:
            self.notes.append(f"unwrap {label}: total expanded-size cap "
                              f"({self.max_total}) hit; {name!r} skipped")
            return False
        if size > 1024 * 1024 and source_size > 0 \
                and size / source_size > MAX_EXPANSION_RATIO:
            self.notes.append(f"unwrap {label}: member {name!r} expansion ratio "
                              f"{size / source_size:.0f}x over {MAX_EXPANSION_RATIO}x "
                              "bomb guard; skipped")
            return False
        self.members += 1
        self.total += size
        return True


def _bounded_stream(data: bytes, kind: str, cap: int) -> bytes | None:
    """Decompress a single stream reading at most cap+1 bytes out."""
    try:
        obj: Any
        if kind == "gzip":
            obj = zlib.decompressobj(31)
        elif kind == "zlib":
            obj = zlib.decompressobj(zlib.MAX_WBITS)
        elif kind == "bz2":
            obj = bz2.BZ2Decompressor()
        else:  # xz / lzma-alone
            obj = lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)
        out = obj.decompress(data, cap + 1)
    except (zlib.error, OSError, EOFError, lzma.LZMAError):
        return None
    if not out or len(out) > cap:
        return None
    return bytes(out)


def _container_kind(data: bytes) -> str | None:
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"BZh") and len(data) > 3 and 49 <= data[3] <= 57:
        return "bz2"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if len(data) >= 2 and data[0] == 0x78 and (data[0] * 256 + data[1]) % 31 == 0:
        return "zlib"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    # Old v7 tar has no ustar magic; a 512-multiple that tarfile parses
    # with sane members is a tar. Trial-parse is cheap at these sizes.
    if len(data) >= 1024 and len(data) % 512 == 0:
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                if tf.getmembers():
                    return "tar"
        except tarfile.TarError:
            pass
    return None


def _expand_zip(data: bytes, chain: tuple[str, ...], budget: _Budget,
                step: str) -> list[UnwrappedMember]:
    out: list[UnwrappedMember] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                mode = info.external_attr >> 16
                if not _safe_member_name(info.filename):
                    budget.notes.append(
                        f"unwrap {'>'.join(chain + (step,))}: refused unsafe "
                        f"entry {info.filename!r}")
                    continue
                if mode and (mode & 0o170000) == 0o120000:
                    budget.notes.append(
                        f"unwrap {'>'.join(chain + (step,))}: refused symlink "
                        f"entry {info.filename!r}")
                    continue
                if not budget.admit(info.filename, info.file_size, len(data),
                                    chain + (step,)):
                    continue
                try:
                    content = zf.read(info)
                except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                    budget.notes.append(
                        f"unwrap {'>'.join(chain + (step,))}: entry "
                        f"{info.filename!r} unreadable ({exc})")
                    continue
                out.append(UnwrappedMember(info.filename, content,
                                           chain + (step, info.filename)))
    except (zipfile.BadZipFile, OSError):
        return []
    return out


def _expand_tar(data: bytes, chain: tuple[str, ...], budget: _Budget,
                step: str) -> list[UnwrappedMember]:
    out: list[UnwrappedMember] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                if not _safe_member_name(member.name):
                    budget.notes.append(
                        f"unwrap {'>'.join(chain + (step,))}: refused unsafe "
                        f"entry {member.name!r}")
                    continue
                if not member.isfile():
                    kind = ("symlink" if member.issym() else
                            "hardlink" if member.islnk() else "special file")
                    budget.notes.append(
                        f"unwrap {'>'.join(chain + (step,))}: refused {kind} "
                        f"entry {member.name!r}")
                    continue
                if not budget.admit(member.name, member.size, len(data),
                                    chain + (step,)):
                    continue
                handle = tf.extractfile(member)
                if handle is None:
                    continue
                content = handle.read(budget.max_member + 1)
                if len(content) > budget.max_member:
                    budget.notes.append(
                        f"unwrap {'>'.join(chain + (step,))}: member "
                        f"{member.name!r} over per-member cap; skipped")
                    continue
                out.append(UnwrappedMember(member.name, content,
                                           chain + (step, member.name)))
    except (tarfile.TarError, OSError, EOFError):
        return []
    return out


def _expand(data: bytes, chain: tuple[str, ...], budget: _Budget,
            step: str | None = None) -> list[UnwrappedMember]:
    kind = _container_kind(data)
    if kind is None:
        return []
    step = step or kind
    if kind == "zip":
        return _expand_zip(data, chain, budget, step)
    if kind == "tar":
        return _expand_tar(data, chain, budget, step)
    # Single-stream compression: one pseudo-member, re-fed like any other
    # (a tar.gz is gzip -> tar -> members through plain recursion).
    content = _bounded_stream(data, kind, budget.max_member)
    if content is None:
        budget.notes.append(f"unwrap {'>'.join(chain + (step,))}: {kind} stream "
                            "unreadable or over per-member cap; skipped")
        return []
    name = f"<{kind}-stream>"
    if not budget.admit(name, len(content), len(data), chain + (step,)):
        return []
    return [UnwrappedMember(name, content, chain + (step,))]


_EMBEDDED_MAGICS: list[tuple[bytes, str]] = [
    (b"PK\x03\x04", "zip"), (b"\x1f\x8b", "gzip"),
    (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "xz"),
]


def unwrap_containers(
        data: bytes,
        max_depth: int = MAX_UNWRAP_DEPTH,
        max_members: int = MAX_UNWRAP_MEMBERS,
        max_total: int = MAX_UNWRAP_TOTAL,
        max_member: int = MAX_UNWRAP_MEMBER,
) -> tuple[list[UnwrappedMember], list[str]]:
    """Recursively unwrap nested containers, flattened, with chains.

    zip/tar/gzip/zlib/bz2/xz/lzma in any nesting order, plus archives
    appended after other content (carved at their offset). Bounded by
    depth/member-count/total/per-member caps and an expansion-ratio
    bomb guard; traversal/symlink/hardlink/device entries are refused.
    Identical member bytes are returned once (shortest chain), which
    also stops self-referential container loops. Nothing touches disk.
    """
    budget = _Budget(max_members, max_total, max_member)
    members: list[UnwrappedMember] = []
    seen_hashes: set[str] = set()
    expanded_hashes: set[str] = set()
    queue: deque[tuple[bytes, tuple[str, ...], int]] = deque([(data, (), 0)])
    # Appended archives (PNG+ZIP and friends): carve at offset, same
    # recursive treatment as a root container.
    if _container_kind(data) is None:
        for magic, kind in _EMBEDDED_MAGICS:
            offsets = [m.start() for m in re.finditer(re.escape(magic), data)
                       if m.start() > 0][:3]
            for offset in offsets:
                queue.append((data[offset:], (f"carve-{kind}@{offset}",), 0))
    while queue:
        blob, chain, depth = queue.popleft()
        if depth >= max_depth:
            if _container_kind(blob):
                budget.notes.append(
                    f"unwrap {'>'.join(chain) or 'root'}: depth cap "
                    f"{max_depth} hit; not expanded further")
            continue
        digest = hashlib.sha256(blob).hexdigest()
        if digest in expanded_hashes:
            continue
        expanded_hashes.add(digest)
        # A carved blob's chain already names its step; a root/nested
        # blob's step is its format.
        step = chain[-1] if chain and chain[-1].startswith("carve-") else None
        parent_chain = chain[:-1] if step else chain
        for member in _expand(blob, parent_chain, budget, step):
            member_digest = hashlib.sha256(member.data).hexdigest()
            if member_digest in seen_hashes:
                continue
            seen_hashes.add(member_digest)
            members.append(member)
            if _container_kind(member.data):
                queue.append((member.data, member.chain, depth + 1))
    return members, budget.notes
