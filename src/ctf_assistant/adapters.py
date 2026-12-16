from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Allowlisted tools only. No shell, fixed argv shapes, timeouts everywhere.
ALLOWLIST = {"exiftool", "binwalk", "steghide"}


@dataclass(frozen=True)
class ToolInfo:
    name: str
    path: str | None
    version: str | None


def _run(argv: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    if not argv or Path(argv[0]).name not in ALLOWLIST:
        raise ValueError(f"tool not allowlisted: {argv[:1]}")
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


_VERSION_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?)\b")
_ERROR_MARKERS = ("error", "cannot open", "no such file", "unrecognized", "invalid option")


def parse_tool_version(name: str, raw: str) -> str | None:
    """Extract a version from tool output; None for errors/unparseable text.

    binwalk has no reliable --version across releases (some builds treat it
    as a filename and error out), so callers fall back to --help output,
    whose banner carries e.g. "Binwalk v2.3.4".
    """
    for line in raw.splitlines():
        lowered = line.lower()
        if any(marker in lowered for marker in _ERROR_MARKERS):
            continue
        if name == "binwalk" and "binwalk" not in lowered:
            continue
        match = _VERSION_RE.search(line)
        if match:
            return match.group(1)
    if name != "binwalk":
        match = _VERSION_RE.search(raw)
        if match and not any(marker in raw.lower() for marker in _ERROR_MARKERS):
            return match.group(1)
    return None


def tool_info(name: str) -> ToolInfo:
    if name not in ALLOWLIST:
        raise ValueError(f"tool not allowlisted: {name}")
    path = shutil.which(name)
    if not path:
        return ToolInfo(name, None, None)
    # binwalk: --version errors on some builds; -h/--help banner is the
    # reliable source. Try each shape until one parses, else "unknown".
    attempts = {
        "exiftool": [["-ver"]],
        "binwalk": [["--help"], ["-h"], ["--version"]],
        "steghide": [["--version"]],
    }[name]
    version: str | None = None
    for args in attempts:
        try:
            proc = _run([path, *args], timeout=5)
        except subprocess.TimeoutExpired:
            continue
        version = parse_tool_version(name, proc.stdout + proc.stderr)
        if version:
            break
    return ToolInfo(name, path, version or "unknown")


def parse_exiftool_json(raw: str) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return {str(k): v for k, v in data[0].items()}
    return {}


def parse_binwalk(raw: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(r"\s*(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.+)", line)
        if m:
            out.append({"offset": int(m.group(1)), "hex": m.group(2),
                        "description": m.group(3).strip()})
    return out


def parse_steghide(raw: str) -> dict[str, Any]:
    info: dict[str, Any] = {"embedded": "embedded file" in raw.lower()}
    m = re.search(r'embedded file "([^"]+)"', raw)
    if m:
        info["filename"] = m.group(1)
    m = re.search(r"capacity:\s*([^\n]+)", raw, re.IGNORECASE)
    if m:
        info["capacity"] = m.group(1).strip()
    return info


def run_adapter(name: str, path: Path) -> dict[str, Any]:
    info = tool_info(name)
    if not info.path:
        return {"tool": name, "available": False, "version": None, "result": None}
    argv = {
        "exiftool": [info.path, "-json", "-n", str(path)],
        "binwalk": [info.path, str(path)],
        "steghide": [info.path, "info", str(path)],
    }[name]
    try:
        proc = _run(argv)
        raw = proc.stdout + proc.stderr
    except subprocess.TimeoutExpired:
        return {"tool": name, "available": True, "version": info.version,
                "result": "timeout"}
    parser = {"exiftool": parse_exiftool_json, "binwalk": parse_binwalk,
              "steghide": parse_steghide}[name]
    return {"tool": name, "available": True, "version": info.version,
            "result": parser(raw)}
