"""Regression tests for the 16 Dec 2026 Kali-test issues (fixed in 5.0.1)."""
import base64

from ctf_assistant.adapters import parse_tool_version
from ctf_assistant.decoders import decoder_chain
from ctf_assistant.engine import analyze, classify
from ctf_assistant.flags import dedupe_candidates
from ctf_assistant.models import Artifact, Confidence, FlagCandidate


def test_dedupe_keeps_best_confidence_shortest_chain():
    dupes = [
        FlagCandidate("FLAG{real_x}", Confidence.GUESS, ("base64", "rot13")),
        FlagCandidate("FLAG{real_x}", Confidence.LIKELY, ("base64", "base32")),
        FlagCandidate("FLAG{real_x}", Confidence.LIKELY, ()),
        FlagCandidate("FLAG{real_y}", Confidence.LIKELY, ("hex",)),
    ]
    kept = dedupe_candidates(dupes)
    assert [f.value for f in kept] == ["FLAG{real_x}", "FLAG{real_y}"]
    assert kept[0].confidence is Confidence.LIKELY and kept[0].chain == ()


def test_rot13_false_variant_pruned_but_lone_rot13_kept():
    # Kali case: base64(base32(reverse(flag))) also yielded SYNT{...}.
    layer = base64.b64encode(base64.b32encode(b"FLAG{multilayer_works}"[::-1]))
    flags, _ = decoder_chain(layer)
    values = [f.value for f in flags]
    assert "FLAG{multilayer_works}" in values
    assert not any(v.startswith("SYNT{") for v in values)
    # A genuine ROT13 challenge: no cleaner twin, flag must survive.
    import codecs
    flags, _ = decoder_chain(codecs.encode("FLAG{rot13_challenge}", "rot_13").encode())
    assert any(f.value == "FLAG{rot13_challenge}" for f in flags)


def test_analyze_reports_each_flag_once():
    html = "<!-- FLAG{web_comment} --><form action=/login></form>"
    findings, report = analyze(Artifact("web.html", text=html), "Web", 100)
    assert report.count("- Flag candidate") == 1
    assert [f.value for fd in findings for f in fd.flags] == ["FLAG{web_comment}"]


def test_binwalk_version_parsing():
    assert parse_tool_version("binwalk", "Binwalk v2.3.4\nUsage: binwalk [OPTIONS]") == "2.3.4"
    assert parse_tool_version(
        "binwalk", "General Error: Cannot open file --version") is None
    assert parse_tool_version("binwalk", "usage: binwalk [-h] [file ...]") is None
    assert parse_tool_version("exiftool", "13.55\n") == "13.55"
    assert parse_tool_version("steghide", "steghide version 0.6.0") == "0.6.0"


def test_classify_plain_text_not_crypto():
    solidity = "contract C { function f() public { require(tx.origin == msg.sender); } }"
    scores = classify(Artifact("C.sol", text=solidity))
    assert scores["crypto"] < 0.8 and scores["intel"] == 0.8
    prose = classify(Artifact("t", text="hello world, plain notes about the challenge"))
    assert prose["crypto"] == 0.3
    web = classify(Artifact("w.html", text="<form action=/login></form>"))
    assert web["web"] == 0.9 and web["crypto"] < 0.8
    encoded = base64.b64encode(b"FLAG{classify_me_please}").decode()
    assert classify(Artifact("t", text=encoded))["crypto"] == 0.8
