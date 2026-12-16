from __future__ import annotations

import re
from importlib.metadata import entry_points
from typing import Any

from .plugins.base import Plugin
from .plugins.crypto import CryptoPlugin
from .plugins.forensics import ForensicsPlugin
from .plugins.intel import IntelPlugin
from .plugins.reverse import ReversePlugin
from .plugins.web import WebPlugin

LEARNING: dict[str, str] = {
    "crypto": "Identify encoding vs encryption first. Try decoder chains, hash ID, "
              "frequency/IC, then RSA weak parameters. Evidence = exact decode chain.",
    "forensics": "Hash first, identify magic bytes, metadata/strings, embedded files, "
                 "then category tools (PCAP streams, PNG chunks, ZIP contents).",
    "web": "Map routes/forms/JS endpoints, trace user input to sinks, compare "
           "unauthenticated vs own-account responses. IDOR needs two own accounts.",
    "reverse": "Static first: file type, checksec, strings, imports, decompile. "
               "Never run untrusted binaries outside a sandbox/VM.",
    "pwn": "Mitigations (NX/PIE/canary/RELRO) decide the technique. Find offset by "
           "crash triage in sandbox, then ROP/ret2win/format-string as applicable.",
    "osint": "Public sources only: EXIF, landmarks/text in images (not faces), "
             "Wayback, DNS/cert history, map clue matching. Verify with two sources.",
    "blockchain": "Read contract, list external calls and state writes, check CEI "
                  "order, access control, oracle trust, initializer and proxy setup.",
    "ai": "Find trust boundary: system vs user prompt, tool scope, data leakage, "
          "unsafe model loading (pickle). Test with harmless markers.",
    "hardware": "Identify interface (UART/SPI/I2C/JTAG), voltage and baud, capture "
                "passively first, dump firmware read-only, then strings/binwalk.",
}


def learning_note(category: str) -> str:
    return LEARNING.get(category.lower(),
                        "Classify, form ranked hypotheses, test cheapest first, "
                        "label every flag candidate with evidence.")


def assisted_next_steps(categories: list[str]) -> list[str]:
    steps = [f"{c}: {learning_note(c)}" for c in categories]
    steps.append("Verify any flag candidate with the checker/CTFd before submitting; "
                 "GUESS labels are never submitted.")
    return steps


def builtin_plugins(known_prefixes: tuple[str, ...] = ()) -> list[Plugin]:
    return [CryptoPlugin(known_prefixes), ForensicsPlugin(known_prefixes),
            WebPlugin(known_prefixes), ReversePlugin(known_prefixes),
            IntelPlugin(known_prefixes)]


def validate_plugin(plugin: Any) -> bool:
    return isinstance(plugin, Plugin) and bool(getattr(plugin, "name", ""))


def discover_plugins(known_prefixes: tuple[str, ...] = ()) -> list[Plugin]:
    """Built-ins + entry-point plugins (`pwnpal.plugins` group), validated."""
    plugins = builtin_plugins(known_prefixes)
    eps = entry_points(group="pwnpal.plugins")
    for ep in eps:
        try:
            obj = ep.load()
            instance = obj(known_prefixes) if isinstance(obj, type) else obj
            if validate_plugin(instance):
                plugins.append(instance)
        except Exception as exc:  # noqa: BLE001 - broken plugin must not break core
            _ = exc
            continue
    return plugins


def scaffold_plugin(name: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
        raise ValueError("plugin name must be snake_case")
    cls = "".join(part.title() for part in name.split("_")) + "Plugin"
    return f'''from __future__ import annotations

from ctf_assistant.models import Artifact, Confidence, Finding, Hypothesis, RawResult
from ctf_assistant.plugins.base import BasePlugin


class {cls}(BasePlugin):
    """TODO: describe category, safety limits, evidence standard."""

    name = "{name}"

    def __init__(self, known_prefixes: tuple[str, ...] = ()) -> None:
        self._artifact: Artifact | None = None
        self.known_prefixes = known_prefixes

    def detect(self, artifact: Artifact) -> bool:
        return False  # TODO: cheap signal check, no network/execution

    def hypotheses(self, artifact: Artifact) -> list[Hypothesis]:
        self._artifact = artifact
        return [Hypothesis("{name}-triage", self.name, "Triage", "triage")]

    def run(self, hypothesis: Hypothesis) -> RawResult:
        assert self._artifact is not None
        return RawResult(hypothesis.id, True, "TODO findings", {{"flags": []}})

    def parse(self, raw: RawResult) -> Finding:
        return Finding(self.name, "{name} triage", raw.output,
                       Confidence.LIKELY, raw.output,
                       tuple(raw.data.get("flags", [])))

# Register via pyproject entry point:
# [project.entry-points."pwnpal.plugins"]
# {name} = "your_package.plugin:{cls}"
'''
