from __future__ import annotations

import os
import urllib.request
from dataclasses import dataclass

CAVEAT = ("VeToD enforces domain scope (exact/wildcard, fail-closed), per-target rate "
          "limits and evidence logging. It has NO method/path/IP/port allowlists; "
          "this tool does not build a second proxy.")


@dataclass(frozen=True)
class VeToDConfig:
    proxy_url: str | None

    @classmethod
    def from_env(cls) -> VeToDConfig:
        return cls(os.environ.get("CTF_VETOD_PROXY"))

    def opener(self) -> urllib.request.OpenerDirector:
        if not self.proxy_url:
            raise RuntimeError(
                "web fetch refused: set CTF_VETOD_PROXY to your VeToD proxy. " + CAVEAT)
        handler = urllib.request.ProxyHandler(
            {"http": self.proxy_url, "https": self.proxy_url})
        return urllib.request.build_opener(handler)

    def fetch(self, url: str, timeout: int = 15, cap: int = 2_000_000) -> bytes:
        if not url.startswith(("http://", "https://")):
            raise ValueError("only http(s) challenge URLs")
        req = urllib.request.Request(url, headers={"User-Agent": "pwnpal/5.0"})
        with self.opener().open(req, timeout=timeout) as resp:
            return bytes(resp.read(cap))
