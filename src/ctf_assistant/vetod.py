from __future__ import annotations

import os
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

CAVEAT = ("VeToD enforces domain scope (exact/wildcard, fail-closed), per-target rate "
          "limits and evidence logging. It has NO method/path/IP/port allowlists; "
          "this tool does not build a second proxy.")


class _AlwaysProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that ignores no_proxy/NO_PROXY bypass lists.

    Stock urllib honours no_proxy, so a target on localhost (or any
    no_proxy host) would silently bypass VeToD and fetch direct — exactly
    the fail-open hole this config exists to prevent.
    """

    def proxy_open(self, req: urllib.request.Request, proxy: str,
                   type: str) -> None:
        req.set_proxy(proxy, type)


@dataclass(frozen=True)
class VeToDConfig:
    """Fail-closed VeToD proxy config.

    No proxy configured -> fetch refuses. Proxy unreachable -> the request
    errors through the proxy handler; there is deliberately no direct
    fallback opener, so a dead VeToD can never silently become an
    unscoped direct fetch.
    """

    proxy_url: str | None

    @classmethod
    def from_env(cls) -> VeToDConfig:
        return cls(os.environ.get("CTF_VETOD_PROXY") or None)

    def opener(self) -> urllib.request.OpenerDirector:
        if not self.proxy_url:
            raise RuntimeError(
                "web fetch refused: set CTF_VETOD_PROXY to your VeToD proxy. " + CAVEAT)
        parsed = urlparse(self.proxy_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise RuntimeError(
                f"web fetch refused: invalid CTF_VETOD_PROXY {self.proxy_url!r} "
                "(expected http(s)://host:port). " + CAVEAT)
        handler = _AlwaysProxyHandler(
            {"http": self.proxy_url, "https": self.proxy_url})
        return urllib.request.build_opener(handler)

    def fetch(self, url: str, timeout: int = 15, cap: int = 2_000_000) -> bytes:
        if not url.startswith(("http://", "https://")):
            raise ValueError("only http(s) challenge URLs")
        req = urllib.request.Request(url, headers={"User-Agent": "pwnpal/6.0"})
        with self.opener().open(req, timeout=timeout) as resp:
            return bytes(resp.read(cap))
