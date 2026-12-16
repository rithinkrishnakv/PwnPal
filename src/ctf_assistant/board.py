from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

STATUSES = ("unsolved", "working", "solved", "parked")


@dataclass
class Challenge:
    name: str
    points: int = 0
    category: str = "misc"
    status: str = "unsolved"
    owner: str = ""
    flag: str = ""  # only after checker/CTFd confirms; label in handoff
    notes: str = ""


@dataclass
class TeamBoard:
    """JSON team board: solved/unsolved, owners, timed-CTF clock, handoff."""

    challenges: list[Challenge] = field(default_factory=list)
    started_at: float | None = None
    duration_seconds: int | None = None

    @classmethod
    def load(cls, path: Path) -> TeamBoard:
        if not path.exists():
            return cls()
        data = json.loads(path.read_text())
        return cls([Challenge(**c) for c in data.get("challenges", [])],
                   data.get("started_at"), data.get("duration_seconds"))

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(asdict(self), indent=2))

    def add(self, challenge: Challenge) -> None:
        if challenge.status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if any(c.name == challenge.name for c in self.challenges):
            raise ValueError(f"duplicate challenge: {challenge.name}")
        self.challenges.append(challenge)

    def update(self, name: str, **fields: Any) -> Challenge:
        for challenge in self.challenges:
            if challenge.name == name:
                for key, value in fields.items():
                    if key == "status" and value not in STATUSES:
                        raise ValueError(f"status must be one of {STATUSES}")
                    setattr(challenge, key, value)
                return challenge
        raise KeyError(name)

    def start_timer(self, duration_seconds: int, now: float | None = None) -> None:
        self.started_at = time.time() if now is None else now
        self.duration_seconds = duration_seconds

    def remaining(self, now: float | None = None) -> int | None:
        if self.started_at is None or self.duration_seconds is None:
            return None
        elapsed = (time.time() if now is None else now) - self.started_at
        return max(0, int(self.duration_seconds - elapsed))

    def score(self) -> int:
        return sum(c.points for c in self.challenges if c.status == "solved")

    def handoff(self, now: float | None = None) -> str:
        lines = [f"# Team board — score {self.score()} pts"]
        remaining = self.remaining(now)
        if remaining is not None:
            lines.append(f"Time remaining: {remaining // 3600}h {(remaining % 3600) // 60}m")
        for status in STATUSES:
            group = [c for c in self.challenges if c.status == status]
            if not group:
                continue
            lines.append(f"\n## {status} ({len(group)})")
            for c in sorted(group, key=lambda x: -x.points):
                line = f"- {c.name} ({c.points} pts, {c.category})"
                if c.owner:
                    line += f" owner={c.owner}"
                if c.flag:
                    line += f" flag=`{c.flag}` [CONFIRMED by checker]"
                if c.notes:
                    line += f" — {c.notes}"
                lines.append(line)
        return "\n".join(lines)
