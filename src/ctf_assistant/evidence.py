from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import Finding


class EvidenceStore:
    """Per-challenge hash-chained evidence log (genesis = input hash)."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(db_path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS findings ("
            "challenge TEXT, seq INTEGER, prev_hash TEXT, hash TEXT, "
            "record TEXT, PRIMARY KEY (challenge, seq))"
        )
        self.db.commit()

    @staticmethod
    def _hash(prev: str, record: dict[str, Any]) -> str:
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256((prev + canonical).encode()).hexdigest()

    def append(self, challenge: str, genesis_hash: str, finding: Finding) -> str:
        row = self.db.execute(
            "SELECT seq, hash FROM findings WHERE challenge=? ORDER BY seq DESC LIMIT 1",
            (challenge,),
        ).fetchone()
        seq, prev = (row[0] + 1, row[1]) if row else (0, genesis_hash)
        record = finding.to_dict()
        record["timestamp"] = datetime.now(UTC).isoformat()
        digest = self._hash(prev, record)
        self.db.execute("INSERT INTO findings VALUES (?,?,?,?,?)",
                        (challenge, seq, prev, digest, json.dumps(record, sort_keys=True)))
        self.db.commit()
        return digest

    def verify(self, challenge: str, genesis_hash: str) -> bool:
        prev = genesis_hash
        rows = self.db.execute(
            "SELECT prev_hash, hash, record FROM findings WHERE challenge=? ORDER BY seq",
            (challenge,),
        ).fetchall()
        for prev_hash, digest, record_json in rows:
            if prev_hash != prev:
                return False
            if self._hash(prev, json.loads(record_json)) != digest:
                return False
            prev = digest
        return True

    def close(self) -> None:
        self.db.close()
