from __future__ import annotations

import json
import os
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

COOLDOWN_SECONDS = 30


class CTFdClient:
    """CTFd REST client. Token from CTFD_TOKEN env only; never stored or logged."""

    def __init__(self, base_url: str, token: str | None = None,
                 opener: Callable[..., Any] | None = None) -> None:
        self.base = base_url.rstrip("/")
        self._token = token if token is not None else os.environ.get("CTFD_TOKEN", "")
        self._open = opener or urllib.request.urlopen

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        if not self._token:
            raise RuntimeError("CTFD_TOKEN env var not set")
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Authorization": f"Token {self._token}",
                     "Content-Type": "application/json"})
        with self._open(req, timeout=20) as resp:
            return json.loads(resp.read().decode())

    def pull_challenges(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/api/v1/challenges")
        challenges = data.get("data", []) if isinstance(data, dict) else []
        detailed: list[dict[str, Any]] = []
        for chal in challenges:
            cid = chal.get("id")
            if cid is None:
                continue
            detail = self._request("GET", f"/api/v1/challenges/{cid}")
            detailed.append(detail.get("data", chal) if isinstance(detail, dict) else chal)
        return detailed

    def submit(self, challenge_id: int, flag: str, *, confirmed: bool,
               autonomous: bool = False, state_path: Path | None = None,
               now: float | None = None) -> Any:
        if autonomous:
            raise RuntimeError("autonomous mode cannot submit flags")
        if not confirmed:
            raise RuntimeError("explicit CLI confirmation required before submit")
        state = state_path or Path.home() / ".ctf-assistant-last-submit"
        current = time.time() if now is None else now
        if state.is_file():
            last = float(state.read_text().strip() or 0)
            if current - last < COOLDOWN_SECONDS:
                raise RuntimeError(
                    f"submit cooldown: wait {COOLDOWN_SECONDS - (current - last):.0f}s")
        result = self._request("POST", "/api/v1/submissions",
                               {"challenge_id": challenge_id, "submission": flag})
        state.write_text(str(current))
        return result
