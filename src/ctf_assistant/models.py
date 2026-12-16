from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Confidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    GUESS = "GUESS"


@dataclass(frozen=True)
class Artifact:
    name: str
    data: bytes = b""
    text: str = ""
    path: Path | None = None
    source: str = "input"

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data or self.text.encode()).hexdigest()

    @property
    def content(self) -> bytes:
        return self.data or self.text.encode()


@dataclass(frozen=True)
class Hypothesis:
    id: str
    plugin: str
    title: str
    action: str
    payload: dict[str, Any] = field(default_factory=dict)
    cost: int = 1
    risk: str = "low"


@dataclass(frozen=True)
class RawResult:
    hypothesis_id: str
    success: bool
    output: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FlagCandidate:
    value: str
    confidence: Confidence
    chain: tuple[str, ...] = ()
    evidence: str = ""
    # Provenance, scored centrally in flags.py: "literal" = the exact
    # flag string appeared in evidence/decoded output; "constructed" =
    # assembled from parts (template + password/coords/decoded words);
    # "weak-solve" = decoded via a thin-margin solver key. Only literal
    # candidates may be LIKELY.
    origin: str = "literal"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["confidence"] = self.confidence.value
        d["chain"] = list(self.chain)
        return d


@dataclass(frozen=True)
class Finding:
    plugin: str
    title: str
    detail: str
    confidence: Confidence = Confidence.LIKELY
    evidence: str = ""
    flags: tuple[FlagCandidate, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin": self.plugin,
            "title": self.title,
            "detail": self.detail,
            "confidence": self.confidence.value,
            "evidence": self.evidence,
            "flags": [f.to_dict() for f in self.flags],
        }
