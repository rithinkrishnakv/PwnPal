from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..models import Artifact, Finding, Hypothesis, RawResult


@runtime_checkable
class Plugin(Protocol):
    name: str

    def detect(self, artifact: Artifact) -> bool: ...
    def hypotheses(self, artifact: Artifact) -> list[Hypothesis]: ...
    def run(self, hypothesis: Hypothesis) -> RawResult: ...
    def parse(self, raw: RawResult) -> Finding: ...
    def report(self, finding: Finding) -> str: ...


class BasePlugin:
    name = "base"

    def report(self, finding: Finding) -> str:
        lines = [f"### [{finding.confidence.value}] {finding.title}", "", finding.detail]
        if finding.evidence:
            lines += ["", "Evidence:", "```", finding.evidence[:4000], "```"]
        for flag in finding.flags:
            chain = " -> ".join(flag.chain) or "direct"
            lines.append(f"- Flag candidate [{flag.confidence.value}] `{flag.value}` via {chain}")
        return "\n".join(lines)
