"""VeToD proxy fail-closed tests (V6.2).

A fake proxy records every absolute-URI request it receives; a target
server records direct hits. The property under test throughout:
nothing is ever fetched direct — internal targets, redirects,
rebinding names, dead proxies and no_proxy tricks all either go
through the proxy or fail.
"""
from __future__ import annotations

import socket
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from ctf_assistant.plugins.web import probe_paths
from ctf_assistant.vetod import VeToDConfig, is_internal_host, parse_ip_loose


class _Server:
    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        self.httpd = HTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.thread.join(timeout=5)


@pytest.fixture()
def target() -> Any:
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"DIRECT")

        def log_message(self, *args: object) -> None:
            pass

    server = _Server(Handler)
    server.hits = hits  # type: ignore[attr-defined]
    yield server
    server.close()


@pytest.fixture()
def proxy() -> Any:
    """Fake proxy: logs absolute URIs; /redir?to=<url> 302s, /deny 403s."""
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.path)
            if "/redir?to=" in self.path:
                location = self.path.split("/redir?to=", 1)[1]
                self.send_response(302)
                self.send_header("Location", location)
                self.end_headers()
            elif "/loop" in self.path:
                self.send_response(302)
                self.send_header("Location", "http://challenge.example/loop")
                self.end_headers()
            elif "/deny" in self.path:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"scope denied")
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"via proxy")

        def log_message(self, *args: object) -> None:
            pass

    server = _Server(Handler)
    server.seen = seen  # type: ignore[attr-defined]
    yield server
    server.close()


def cfg(proxy: Any) -> VeToDConfig:
    return VeToDConfig(f"http://127.0.0.1:{proxy.port}")


# ------------------------------------------------------------ IP parsing
@pytest.mark.parametrize("host", [
    "127.0.0.1", "127.1", "0177.0.0.1", "0x7f.0.0.1", "0x7f000001",
    "2130706433", "017700000001", "10.0.0.5", "192.168.1.1", "172.16.0.1",
    "169.254.169.254", "0.0.0.0", "[::1]", "::1", "fe80::1", "fd00::1",
    "::ffff:127.0.0.1", "localhost", "localhost.", "foo.localhost",
    "100.64.0.1", "192.0.2.1",
])
def test_internal_host_forms(host: str) -> None:
    assert is_internal_host(host)


@pytest.mark.parametrize("host", ["8.8.8.8", "1.1.1.1", "example.com",
                                  "challenge.example", "2606:4700:4700::1111"])
def test_public_host_forms(host: str) -> None:
    assert not is_internal_host(host)


def test_parse_ip_loose_rejects_names() -> None:
    assert parse_ip_loose("example.com") is None
    assert parse_ip_loose("999.1.1.1") is None
    assert str(parse_ip_loose("0177.0.0.1")) == "127.0.0.1"
    assert str(parse_ip_loose("2130706433")) == "127.0.0.1"


# ------------------------------------------------------------ always proxied
@pytest.mark.parametrize("url", [
    "http://challenge.example/",
    "http://127.0.0.1:9/secret",
    "http://[::1]:9/secret",
    "http://0177.0.0.1/secret",
    "http://2130706433/secret",
    "http://0x7f000001/secret",
    "http://localhost/secret",
])
def test_fetch_always_via_proxy_never_direct(proxy: Any, target: Any,
                                             url: str) -> None:
    assert cfg(proxy).fetch(url, timeout=5) == b"via proxy"
    assert proxy.seen == [url]          # absolute URI reached the proxy
    assert target.hits == []            # nothing fetched direct


@pytest.mark.parametrize("bypass", ["*", "challenge.example", "127.0.0.1",
                                    "localhost,::1,[::1]", ".example"])
def test_no_proxy_variants_do_not_bypass(proxy: Any, target: Any,
                                         monkeypatch: pytest.MonkeyPatch,
                                         bypass: str) -> None:
    monkeypatch.setenv("no_proxy", bypass)
    monkeypatch.setenv("NO_PROXY", bypass)
    assert cfg(proxy).fetch("http://challenge.example/", timeout=5) == b"via proxy"
    assert proxy.seen == ["http://challenge.example/"]
    assert target.hits == []


def test_dns_rebinding_name_never_resolved_locally(
        proxy: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Target names are resolved by the proxy only.

    Simulate a rebinding resolver (public first, internal after): if
    PwnPal resolved the target itself it would get 127.0.0.1 on the
    second look. It must never ask.
    """
    resolved: list[str] = []
    real_getaddrinfo = socket.getaddrinfo

    def rebinding(host: Any, *args: Any, **kwargs: Any) -> Any:
        resolved.append(str(host))
        if "rebind" in str(host):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("127.0.0.1", 9))]
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    out = cfg(proxy).fetch(
        "http://rebind.example/redir?to=http://rebind2.example/x", timeout=5)
    assert out == b"via proxy"
    assert not any("rebind" in h for h in resolved)


# ------------------------------------------------------------ redirects
@pytest.mark.parametrize("location", [
    "http://127.0.0.1:9/secret",
    "http://[::1]/secret",
    "http://0177.0.0.1/secret",
    "http://2130706433/secret",
    "http://localhost/secret",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/admin",
    "ftp://127.0.0.1/secret",
    "file:///etc/passwd",
    "http://user:pass@challenge.example/secret",
])
def test_redirect_to_internal_or_bad_scheme_refused(
        proxy: Any, target: Any, location: str) -> None:
    with pytest.raises(urllib.error.HTTPError, match="redirect refused|not allowed"):
        cfg(proxy).fetch(f"http://challenge.example/redir?to={location}",
                         timeout=5)
    assert len(proxy.seen) == 1         # second hop never issued
    assert target.hits == []


def test_redirect_within_scope_via_proxy(proxy: Any, target: Any) -> None:
    out = cfg(proxy).fetch(
        "http://challenge.example/redir?to=http://challenge.example/ok",
        timeout=5, allowed_hosts=("challenge.example",))
    assert out == b"via proxy"
    assert proxy.seen == [
        "http://challenge.example/redir?to=http://challenge.example/ok",
        "http://challenge.example/ok",
    ]
    assert target.hits == []


def test_redirect_out_of_scope_refused(proxy: Any) -> None:
    with pytest.raises(urllib.error.HTTPError, match="outside scope"):
        cfg(proxy).fetch(
            "http://challenge.example/redir?to=http://other.example/x",
            timeout=5, allowed_hosts=("challenge.example",))
    assert len(proxy.seen) == 1


def test_redirect_loop_capped(proxy: Any) -> None:
    with pytest.raises(urllib.error.HTTPError):
        cfg(proxy).fetch("http://challenge.example/loop", timeout=5)
    assert 1 < len(proxy.seen) <= 7


def test_local_challenge_redirect_within_itself(proxy: Any) -> None:
    out = cfg(proxy).fetch(
        "http://127.0.0.1:8080/redir?to=http://127.0.0.1:8080/login",
        timeout=5)
    assert out == b"via proxy"
    assert len(proxy.seen) == 2


# ------------------------------------------------------------ proxy failure
def test_proxy_403_is_error_not_fallback(proxy: Any, target: Any) -> None:
    with pytest.raises(urllib.error.HTTPError):
        cfg(proxy).fetch("http://challenge.example/deny", timeout=5)
    assert target.hits == []


@pytest.mark.parametrize("bad", [
    "socks5://127.0.0.1:1080", "127.0.0.1:8080", "http://",
    "http://127.0.0.1:99999", "http://127.0.0.1:abc",
    "http://user:secret@127.0.0.1:8080/path", "ftp://127.0.0.1:21",
])
def test_invalid_proxy_refused_without_echoing_credentials(bad: str) -> None:
    with pytest.raises(RuntimeError, match="invalid CTF_VETOD_PROXY") as exc:
        VeToDConfig(bad).fetch("http://challenge.example/", timeout=5)
    assert "secret" not in str(exc.value)


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "ftp://challenge.example/x",
    "http://user:pass@challenge.example/", "http://challenge.example:99999/",
    "http://challenge .example/", "http:\\\\challenge.example\\",
    "challenge.example/no-scheme",
])
def test_invalid_target_url_refused(proxy: Any, url: str) -> None:
    with pytest.raises(ValueError):
        cfg(proxy).fetch(url, timeout=5)
    assert proxy.seen == []


def test_allowed_hosts_checked_before_proxy(proxy: Any) -> None:
    with pytest.raises(ValueError, match="not in allowlisted scope"):
        cfg(proxy).fetch("http://evil.example/", timeout=5,
                         allowed_hosts=("challenge.example",))
    assert proxy.seen == []


# ------------------------------------------------------------ probe_paths
def test_probe_paths_scope_hardening() -> None:
    calls: list[str] = []

    def fetcher(url: str) -> bytes:
        calls.append(url)
        return b"ok"

    # Scope comparison is case/trailing-dot insensitive.
    out = probe_paths("http://Challenge.Example.", ["/robots.txt"],
                      ("challenge.example",), fetcher)
    assert "200" not in out[0] and calls
    for base, paths in [
        ("ftp://challenge.example", ["/"]),
        ("http://user@challenge.example", ["/"]),
        ("http://challenge.example", ["//evil.example/x"]),
        ("http://challenge.example", ["/\\evil"]),
        ("http://challenge.example", ["/ok path"]),
        ("http://evil.example", ["/"]),
    ]:
        with pytest.raises(ValueError):
            probe_paths(base, paths, ("challenge.example",), fetcher)
