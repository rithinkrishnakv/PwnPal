from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from ..flags import find_flags
from ..models import Artifact, Confidence, Finding, Hypothesis, RawResult
from .base import BasePlugin

Fetcher = Callable[[str], bytes]

SOURCE_PATTERNS: list[tuple[str, str, str]] = [
    (r"<!--(.{0,200}?)-->", "HTML comment", "check comments for hints/endpoints"),
    (r"(?:fetch|axios\.\w+|XMLHttpRequest|\$\.ajax)\s*\(\s*['\"]([^'\"]+)",
     "JS endpoint", "map API routes; test authz with own accounts only"),
    (r"<form[^>]+(?:action=['\"]([^'\"]*)['\"])?[^>]*>", "form",
     "note method/fields; CSRF token present?"),
    (r"(?:SELECT|INSERT|UPDATE|DELETE)\b[^;'\"]{0,120}(?:\+|\$\{|%s|format\()",
     "SQL string building", "SQLi hypothesis (CTF target only, benign probe first)"),
    (r"render_template_string|jinja2\.Template|Template\(.*request|eval\(|exec\(",
     "template/eval sink", "SSTI/code-exec hypothesis; confirm with harmless marker"),
    (r"request\.(?:args|form|json|cookies|headers)", "user input source",
     "trace input to sinks; IDOR if object ids come from client"),
    (r"/(?:admin|debug|internal|api/v\d+|graphql|swagger|openapi)[\w/.-]*",
     "interesting route", "check unauthenticated vs own-account access"),
    (r"(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{4,}['\"]",
     "hardcoded secret-looking string", "verify if real or fixture; never use others' creds"),
    (r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", "JWT",
     "decode claims (no forging); check alg/exp/role claims"),
    (r"Set-Cookie:\s*([^\n]+)", "Set-Cookie header",
     "check HttpOnly/Secure/SameSite flags"),
]


def decode_jwt(token: str) -> dict[str, Any]:
    """Decode header/claims only. Never forges or verifies signatures."""
    parts = token.split(".")
    out: dict[str, Any] = {"parts": len(parts)}
    for label, part in zip(("header", "claims"), parts[:2], strict=False):
        try:
            padded = part + "=" * (-len(part) % 4)
            out[label] = json.loads(base64.urlsafe_b64decode(padded))
        except (ValueError, UnicodeDecodeError):
            out[label] = "undecodable"
    out["signature_present"] = len(parts) == 3 and bool(parts[2])
    return out


def audit_source(text: str) -> list[str]:
    notes: list[str] = []
    for pattern, label, hint in SOURCE_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE | re.DOTALL):
            snippet = match.group(0).strip().replace("\n", " ")[:160]
            notes.append(f"{label}: {snippet} -> {hint}")
            if label == "JWT":
                notes.append(f"JWT decoded (unverified): {decode_jwt(match.group(0))}")
            if label == "Set-Cookie header":
                cookie = match.group(1)
                missing = [f for f in ("HttpOnly", "Secure", "SameSite")
                           if f.lower() not in cookie.lower()]
                if missing:
                    notes.append(f"cookie missing flags: {', '.join(missing)}")
            if len(notes) >= 80:
                return notes
    if re.search(r"\{\{.*\}\}|\{%.*%\}", text):
        notes.append("template syntax present -> SSTI hypothesis if user input reaches render")
    if re.search(r"[?&](?:id|user|account|file|page|order)=\d+", text):
        notes.append("numeric object id in URL -> IDOR hypothesis (own two accounts only)")
    return notes


class RateLimiter:
    def __init__(self, min_interval: float = 1.0,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if min_interval < 0.2:
            raise ValueError("rate limit floor is 0.2s between requests (max 5/s)")
        self.min_interval = min_interval
        self.clock = clock
        self.sleep = sleep
        self._last: float | None = None

    def wait(self) -> None:
        now = self.clock()
        if self._last is not None:
            delay = self.min_interval - (now - self._last)
            if delay > 0:
                self.sleep(delay)
                now = self.clock()
        self._last = now


def probe_paths(base_url: str, paths: list[str], scope_hosts: tuple[str, ...],
                fetcher: Fetcher, limiter: RateLimiter | None = None,
                max_requests: int = 20) -> list[str]:
    """GET-only probes. Caller supplies VeToD-backed fetcher; scope is exact-host."""
    host = urlparse(base_url).hostname or ""
    if host not in scope_hosts:
        raise ValueError(f"host {host!r} not in allowlisted scope {scope_hosts}")
    if len(paths) > max_requests:
        raise ValueError(f"too many probe paths (cap {max_requests})")
    limiter = limiter or RateLimiter()
    results: list[str] = []
    for path in paths:
        if not path.startswith("/") or "://" in path:
            raise ValueError(f"probe path must be relative: {path!r}")
        limiter.wait()
        body = fetcher(base_url.rstrip("/") + path)
        text = body.decode(errors="ignore")
        flags = find_flags(text)
        results.append(f"GET {path}: {len(body)} bytes"
                       + (f", flag candidates {[f.value for f in flags]}" if flags else ""))
    return results


class WebPlugin(BasePlugin):
    name = "web"

    def __init__(self, known_prefixes: tuple[str, ...] = ()) -> None:
        self._artifact: Artifact | None = None
        self.known_prefixes = known_prefixes

    def detect(self, artifact: Artifact) -> bool:
        text = artifact.content[:200_000].decode(errors="ignore").lower()
        return any(s in text for s in ("<html", "<form", "http://", "https://",
                                        "fetch(", "set-cookie", "eyj", "def app",
                                        "express()", "flask", "django", "laravel"))

    def hypotheses(self, artifact: Artifact) -> list[Hypothesis]:
        self._artifact = artifact
        return [Hypothesis("web-audit", self.name,
                           "Web source/headers audit (offline)", "audit")]

    def run(self, hypothesis: Hypothesis) -> RawResult:
        assert self._artifact is not None
        text = self._artifact.content.decode(errors="ignore")
        notes = audit_source(text)
        notes.append("Active probes are NOT run by analyze; use `pwnpal probe` "
                     "with VeToD proxy + exact --scope-host (GET only, rate-limited).")
        flags = find_flags(text, (), self.known_prefixes)
        for token in re.findall(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
                                text):
            decoded = json.dumps(decode_jwt(token), default=str)
            flags += find_flags(decoded, ("jwt-claims",), self.known_prefixes)
        return RawResult(hypothesis.id, True, "\n".join(notes) or "no web signals",
                         {"flags": flags, "notes": notes})

    def parse(self, raw: RawResult) -> Finding:
        return Finding(self.name, "Web audit hypotheses", raw.output,
                       Confidence.LIKELY, raw.output,
                       tuple(raw.data.get("flags", [])))
