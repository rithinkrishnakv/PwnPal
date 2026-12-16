import base64
import json
import struct

import pytest

from ctf_assistant.board import Challenge, TeamBoard
from ctf_assistant.engine import analyze, classify
from ctf_assistant.models import Artifact, Confidence
from ctf_assistant.plugins import IntelPlugin, Plugin, ReversePlugin, WebPlugin
from ctf_assistant.plugins.intel import intel_notes
from ctf_assistant.plugins.reverse import parse_elf, parse_pe, pwn_scaffold
from ctf_assistant.plugins.web import RateLimiter, audit_source, decode_jwt, probe_paths
from ctf_assistant.sdk import discover_plugins, learning_note, scaffold_plugin, validate_plugin


def jwt() -> str:
    def enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'none'})}.{enc({'user': 'a', 'role': 'user'})}."


def test_v2_web_audit_and_jwt():
    html = (f"<!-- TODO admin --><form action='/login'></form>"
            f"<script>fetch('/api/v1/users?id=1')</script>"
            f"Set-Cookie: session=x; Path=/\n{ jwt() } FLAG{{web_fixture}}")
    notes = audit_source(html)
    joined = "\n".join(notes)
    assert "HTML comment" in joined and "JS endpoint" in joined
    assert "cookie missing flags" in joined and "IDOR" in joined
    assert decode_jwt(jwt())["claims"]["role"] == "user"
    findings, report = analyze(Artifact("index.html", text=html), "Web", 200, mode="learning")
    assert any(f.plugin == "web" for f in findings)
    assert "Learning notes" in report and "FLAG{web_fixture}" in report


def test_v2_probe_scope_and_rate():
    calls: list[str] = []
    sleeps: list[float] = []
    clock = [0.0]

    def fetcher(url: str) -> bytes:
        calls.append(url)
        return b"ok FLAG{probe_fixture}"

    limiter = RateLimiter(1.0, clock=lambda: clock[0],
                          sleep=lambda s: (sleeps.append(s), clock.__setitem__(0, clock[0] + s)))
    out = probe_paths("https://ctf.example", ["/robots.txt", "/admin"],
                      ("ctf.example",), fetcher, limiter)
    assert len(calls) == 2 and sleeps == [1.0] and "FLAG{probe_fixture}" in out[0]
    with pytest.raises(ValueError):
        probe_paths("https://evil.example", ["/"], ("ctf.example",), fetcher)
    with pytest.raises(ValueError):
        RateLimiter(0.01)


def minimal_elf() -> bytes:
    data = bytearray(256)
    data[:4] = b"\x7fELF"
    data[4] = 2  # 64-bit
    data[5] = 1  # little endian
    struct.pack_into("<HH", data, 16, 3, 62)  # ET_DYN, x86-64
    struct.pack_into("<QQQ", data, 24, 0x1050, 64, 0)  # entry, phoff, shoff
    struct.pack_into("<HH", data, 54, 56, 1)  # phentsize, phnum
    struct.pack_into("<II", data, 64, 0x6474E551, 6)  # GNU_STACK RW (NX)
    return bytes(data) + b"__stack_chk_fail\x00win\x00/bin/sh\x00FLAG{elf_fixture}\x00"


def minimal_pe() -> bytes:
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", data, 0x84, 0x8664, 1)
    struct.pack_into("<H", data, 0x94, 240)  # opt size
    struct.pack_into("<H", data, 0x98, 0x20B)  # PE32+
    struct.pack_into("<H", data, 0x98 + 70, 0x40 | 0x100)  # ASLR+NX
    sec = 0x98 + 240
    data[sec:sec + 5] = b".text"
    return bytes(data)


def test_v3_reverse_triage():
    elf_notes = "\n".join(parse_elf(minimal_elf()))
    assert "ELF64" in elf_notes and "PIE" in elf_notes and "NX stack" in elf_notes
    pe_notes = "\n".join(parse_pe(minimal_pe()))
    assert "PE32+" in pe_notes and "ASLR" in pe_notes and ".text" in pe_notes
    assert "sandbox" in pwn_scaffold("chal")
    findings, report = analyze(Artifact("chal", minimal_elf()), "Pwn", 300)
    assert any(f.plugin == "reverse" for f in findings)
    assert "never executes" in report or "Static RE" in report
    assert isinstance(ReversePlugin(), Plugin)


def test_v4_intel_hints():
    text = ("OSINT geolocate @someuser https://example.com/x 12.9716, 77.5946\n"
            "pragma solidity ^0.8.0; contract C { function f() public { "
            "require(tx.origin == owner); msg.sender.call{value: 1}(\"\"); } }\n"
            "addr 0x1234567890abcdef1234567890abcdef12345678 uart baud prompt injection")
    notes = "\n".join(intel_notes(text, "C.sol"))
    assert "OSINT" in notes and "no facial" in notes
    assert "tx.origin" in notes and "reentrancy" in notes
    assert "Ethereum-style" in notes and "Hardware signals" in notes
    assert "AI/ML signals" in notes
    assert isinstance(IntelPlugin(), Plugin)
    assert isinstance(WebPlugin(), Plugin)


def test_v5_board_sdk_modes(tmp_path):
    board = TeamBoard()
    board.add(Challenge("Warmup", 100, "web"))
    board.add(Challenge("Hard", 500, "pwn", owner="Rithin"))
    board.update("Warmup", status="solved", flag="FLAG{warmup}")
    board.start_timer(3600, now=1000.0)
    assert board.score() == 100
    assert board.remaining(now=1600.0) == 3000
    handoff = board.handoff(now=1600.0)
    assert "solved (1)" in handoff and "FLAG{warmup}" in handoff
    path = tmp_path / "board.json"
    board.save(path)
    assert TeamBoard.load(path).score() == 100
    with pytest.raises(ValueError):
        board.add(Challenge("Warmup"))
    assert "two own accounts" in learning_note("web")
    scaffold = scaffold_plugin("my_cat")
    assert "class MyCatPlugin" in scaffold and "pwnpal.plugins" in scaffold
    plugins = discover_plugins()
    assert {p.name for p in plugins} >= {"crypto", "forensics", "web", "reverse", "intel"}
    assert all(validate_plugin(p) for p in plugins)
    _f, report = analyze(Artifact("t", text="hello"), "Demo", 100, mode="autonomous")
    assert "never submits" in report
    assert classify(Artifact("chal", minimal_elf()))["reverse"] == 0.95
    # decoy still GUESS through full engine
    findings, _ = analyze(Artifact("t", text="FLAG{fake_decoy}"), "D", 10)
    flags = [f for finding in findings for f in finding.flags]
    assert flags and all(f.confidence is Confidence.GUESS for f in flags
                         if "fake" in f.value)
