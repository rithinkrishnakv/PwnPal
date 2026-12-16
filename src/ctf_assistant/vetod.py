from __future__ import annotations

import base64
import ipaddress
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import IO, Any
from urllib.parse import unquote, urlparse

CAVEAT = ("VeToD enforces domain scope (exact/wildcard, fail-closed), per-target rate "
          "limits and evidence logging. It has NO method/path/IP/port allowlists; "
          "this tool does not build a second proxy.")


def normalize_host(host: str) -> str:
    """Canonical host for scope comparison: lowercase, no trailing dot/brackets."""
    host = host.strip().strip("[]").rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return host


def _parse_ip_part(part: str) -> int | None:
    """One inet_aton-style component: decimal, octal (leading 0), or hex."""
    if not part:
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0") and part.isdigit():
            return int(part, 8)
        if part.isdigit():
            return int(part, 10)
    except ValueError:
        return None
    return None


def parse_ip_loose(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal in any form a resolver/proxy might accept.

    Covers dotted decimal, octal/hex components (0177.0.0.1, 0x7f.0.0.1),
    short forms (127.1), single-integer forms (2130706433, 0x7f000001,
    017700000001), and IPv6 (incl. zone ids). Returns None for DNS names.
    String blocklists miss these; parsing does not.
    """
    host = normalize_host(host)
    if ":" in host:  # IPv6 literal
        try:
            return ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            return None
    parts = host.split(".")
    if len(parts) > 4:
        return None
    values: list[int] = []
    for part in parts:
        value = _parse_ip_part(part)
        if value is None:
            return None
        values.append(value)
    # inet_aton semantics: last component fills the remaining bytes.
    head, last = values[:-1], values[-1]
    if any(v > 255 for v in head):
        return None
    remaining = 4 - len(head)
    if last >= 256 ** remaining:
        return None
    octets = head + [(last >> (8 * i)) & 0xFF for i in range(remaining - 1, -1, -1)]
    return ipaddress.IPv4Address(bytes(octets))


def is_internal_host(host: str) -> bool:
    """Loopback/private/link-local/reserved IP (any encoding) or localhost name."""
    normalized = normalize_host(host)
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    ip = parse_ip_loose(normalized)
    if ip is None:
        return False
    # IPv4-mapped / 6to4 / Teredo IPv6 can embed an internal IPv4.
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is not None:
            return not embedded.is_global
        if ip.teredo is not None:
            return not ip.teredo[1].is_global
    return not ip.is_global


def _validate_url(url: str, what: str) -> tuple[str, str]:
    """Return (scheme, normalized host) or raise ValueError. Fail closed."""
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url) or "\\" in url:
        raise ValueError(f"{what} URL contains whitespace/control/backslash: {url!r}")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"only http(s) {what} URLs, got scheme {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"{what} URL must not embed credentials")
    host = parsed.hostname
    if not host:
        raise ValueError(f"{what} URL has no host: {url!r}")
    try:
        _ = parsed.port  # raises on out-of-range / non-numeric port
    except ValueError as exc:
        raise ValueError(f"{what} URL has an invalid port: {url!r}") from exc
    return parsed.scheme, normalize_host(host)


class _AlwaysProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that ignores no_proxy/NO_PROXY bypass lists.

    Stock urllib honours no_proxy, so a target on localhost (or any
    no_proxy host) would silently bypass VeToD and fetch direct — exactly
    the fail-open hole this config exists to prevent. This handler never
    consults the bypass list: every http/https request is set to go
    through the configured proxy, and the target hostname is resolved
    by the proxy, never locally (so DNS rebinding of the target name
    cannot steer a direct connection — there is no direct connection).
    """

    def proxy_open(self, req: urllib.request.Request, proxy: str,
                   type: str) -> None:
        parsed = urlparse(proxy)
        hostport = parsed.netloc.rsplit("@", 1)[-1]
        if parsed.username:
            user = unquote(parsed.username)
            password = unquote(parsed.password or "")
            creds = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
            req.add_header("Proxy-authorization", "Basic " + creds)
        # set_proxy wants host:port, NOT the full proxy URL. Passing the
        # URL makes urllib try to resolve "http://host:port" as a DNS
        # name — the request then fails (or worse, resolves elsewhere)
        # instead of reaching the proxy.
        req.set_proxy(hostport, parsed.scheme or type)


class _GuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirects stay inside the same trust boundary as the first request.

    A scoped challenge URL that 302s to http://169.254.169.254/ or
    ftp://127.0.0.1/ must not widen scope: only http(s) redirects, no
    embedded credentials, no https->http downgrade, redirect host must
    be in the allowlist when one is set, and redirects to internal
    hosts are refused unless the initial URL was that same internal
    host (a local challenge redirecting within itself). Every hop is
    re-proxied by _AlwaysProxyHandler; nothing is fetched direct.
    """

    max_redirections = 5

    def __init__(self, initial_scheme: str, initial_host: str,
                 allowed_hosts: tuple[str, ...] | None) -> None:
        super().__init__()
        self._initial_scheme = initial_scheme
        self._initial_host = initial_host
        self._allowed = (tuple(normalize_host(h) for h in allowed_hosts)
                         if allowed_hosts else None)

    def redirect_request(self, req: urllib.request.Request, fp: IO[bytes],
                         code: int, msg: str, headers: Any,
                         newurl: str) -> urllib.request.Request:
        try:
            scheme, host = _validate_url(newurl, "redirect")
        except ValueError as exc:
            raise urllib.error.HTTPError(
                req.full_url, code, f"redirect refused: {exc}", headers, fp) from exc
        if self._initial_scheme == "https" and scheme == "http":
            raise urllib.error.HTTPError(
                req.full_url, code,
                "redirect refused: https->http downgrade", headers, fp)
        if self._allowed is not None and host not in self._allowed:
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"redirect refused: host {host!r} outside scope "
                f"{self._allowed}", headers, fp)
        if is_internal_host(host) and host != self._initial_host:
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"redirect refused: internal host {host!r}", headers, fp)
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        assert new_req is not None
        # Never forward credentials across a redirect hop.
        for header in ("Authorization", "Proxy-authorization", "Cookie"):
            new_req.remove_header(header)
        return new_req


@dataclass(frozen=True)
class VeToDConfig:
    """Fail-closed VeToD proxy config.

    No proxy configured -> fetch refuses. Proxy unreachable / erroring ->
    the request errors through the proxy handler; there is deliberately
    no direct fallback opener (and no FTP/file/data handlers at all),
    so a dead VeToD can never silently become an unscoped direct fetch.
    """

    proxy_url: str | None

    @classmethod
    def from_env(cls) -> VeToDConfig:
        return cls(os.environ.get("CTF_VETOD_PROXY") or None)

    def _validated_proxy(self) -> str:
        if not self.proxy_url:
            raise RuntimeError(
                "web fetch refused: set CTF_VETOD_PROXY to your VeToD proxy. " + CAVEAT)
        parsed = urlparse(self.proxy_url)
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or port is not None and not (0 < port < 65536)
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            # Do not echo the raw value: it may embed proxy credentials.
            raise RuntimeError(
                "web fetch refused: invalid CTF_VETOD_PROXY "
                "(expected http(s)://host:port). " + CAVEAT)
        return self.proxy_url

    def opener(self, initial_scheme: str = "http", initial_host: str = "",
               allowed_hosts: tuple[str, ...] | None = None
               ) -> urllib.request.OpenerDirector:
        proxy = self._validated_proxy()
        opener = urllib.request.OpenerDirector()
        # Explicit handler set only. build_opener() would also install
        # FTP/file/data handlers — a redirect to ftp:// or file:// must
        # have no handler to land on.
        for handler in (
            _AlwaysProxyHandler({"http": proxy, "https": proxy}),
            urllib.request.HTTPDefaultErrorHandler(),
            _GuardedRedirectHandler(initial_scheme, initial_host, allowed_hosts),
            urllib.request.HTTPHandler(),
            urllib.request.HTTPSHandler(),
            urllib.request.HTTPErrorProcessor(),
        ):
            opener.add_handler(handler)
        return opener

    def fetch(self, url: str, timeout: int = 15, cap: int = 2_000_000,
              allowed_hosts: tuple[str, ...] | None = None) -> bytes:
        scheme, host = _validate_url(url, "challenge")
        if allowed_hosts is not None:
            allowed = tuple(normalize_host(h) for h in allowed_hosts)
            if host not in allowed:
                raise ValueError(f"host {host!r} not in allowlisted scope {allowed}")
        req = urllib.request.Request(url, headers={"User-Agent": "pwnpal/6.2"})
        opener = self.opener(scheme, host, allowed_hosts)
        with opener.open(req, timeout=timeout) as resp:
            return bytes(resp.read(cap))

