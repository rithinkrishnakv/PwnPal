import base64
import json
import zipfile
from pathlib import Path

import pytest

from ctf_assistant.adapters import parse_binwalk, parse_exiftool_json, parse_steghide, tool_info
from ctf_assistant.ctfd import CTFdClient
from ctf_assistant.decoders import decoder_chain, hash_identify
from ctf_assistant.engine import analyze
from ctf_assistant.evidence import EvidenceStore
from ctf_assistant.flags import find_flags
from ctf_assistant.intake import safe_extract_zip
from ctf_assistant.models import Artifact, Confidence, Finding
from ctf_assistant.plugins import CryptoPlugin, ForensicsPlugin, Plugin
from ctf_assistant.rsa_checks import rsa_findings, wiener
from ctf_assistant.wordlist import find_wordlist

FIX = Path(__file__).parent / "fixtures"


def test_plugin_protocol():
    assert isinstance(CryptoPlugin(), Plugin)
    assert isinstance(ForensicsPlugin(), Plugin)


def test_decoder_chain_multilayer():
    flag = b"OXCODE{chain_works_123}"
    layer = base64.b64encode(flag)
    layer = bytes(b ^ 0x42 for b in layer)
    layer = base64.b64encode(layer)
    flags, _ = decoder_chain(layer, known_prefixes=("OXCODE",))
    assert any(f.value == flag.decode() and f.confidence is Confidence.LIKELY for f in flags)


def test_decoy_labelled_guess():
    flags = find_flags("FLAG{fake_decoy_flag} and OXCODE{real_looking}")
    by_value = {f.value: f.confidence for f in flags}
    assert by_value["FLAG{fake_decoy_flag}"] is Confidence.GUESS
    assert by_value["OXCODE{real_looking}"] is Confidence.LIKELY


def test_hash_and_rsa():
    assert hash_identify("a" * 64) == ["SHA-256"]
    assert any("small public exponent" in n for n in rsa_findings("n=3233 e=3 c=27"))
    assert wiener(3233, 17) is None or isinstance(wiener(3233, 17), int)


def test_zip_slip_guard(tmp_path):
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../escape.txt", "x")
    with pytest.raises(ValueError):
        safe_extract_zip(evil, tmp_path / "out")
    good = tmp_path / "good.zip"
    with zipfile.ZipFile(good, "w") as zf:
        zf.writestr("a/b.txt", "hi")
    assert len(safe_extract_zip(good, tmp_path / "out2")) == 1


def test_golden_adapters():
    assert parse_exiftool_json((FIX / "exiftool.json").read_text())["Comment"] == "hello"
    rows = parse_binwalk((FIX / "binwalk.txt").read_text())
    assert rows[1]["offset"] == 1234 and "Zip" in rows[1]["description"]
    info = parse_steghide((FIX / "steghide.txt").read_text())
    assert info == {"embedded": True, "filename": "secret.txt", "capacity": "1.2 KB"}
    assert tool_info("exiftool").name == "exiftool"  # graceful whether installed or not


def test_wordlist_fallback():
    path, builtin = find_wordlist("/nonexistent/rockyou.txt")
    assert path is None or path.is_file()
    if path is None:
        assert "password" in builtin


def test_evidence_hash_chain(tmp_path):
    store = EvidenceStore(tmp_path / "ev.db")
    store.append("chal", "genesis", Finding("crypto", "a", "b"))
    store.append("chal", "genesis", Finding("crypto", "c", "d"))
    assert store.verify("chal", "genesis")
    assert not store.verify("chal", "wrong-genesis")
    store.close()


def test_analyze_report_labels(tmp_path):
    encoded = base64.b64encode(b"FLAG{fixture_flag}").decode()
    findings, report = analyze(Artifact("t", text=encoded), "Demo", 100,
                               db_path=tmp_path / "ev.db")
    assert "Demo (100 pts)" in report
    assert "FLAG{fixture_flag}" in report
    assert "CONFIRMED]" not in report.split("Flag candidate")[1].splitlines()[0]
    assert findings


def test_ctfd_pull_and_submit_guards(tmp_path):
    calls = []

    class Resp:
        def __init__(self, payload):
            self.payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps(self.payload).encode()

    def opener(req, timeout=20):
        calls.append((req.method, req.full_url))
        if req.full_url.endswith("/api/v1/challenges"):
            return Resp({"data": [{"id": 1, "name": "Warmup", "value": 100}]})
        if "/challenges/1" in req.full_url:
            return Resp({"data": {"id": 1, "name": "Warmup", "value": 100,
                                  "description": "d", "files": []}})
        return Resp({"data": {"status": "correct"}})

    client = CTFdClient("https://ctf.example", token="secret-token", opener=opener)
    assert client.pull_challenges()[0]["name"] == "Warmup"
    with pytest.raises(RuntimeError):
        client.submit(1, "FLAG{x}", confirmed=False)
    with pytest.raises(RuntimeError):
        client.submit(1, "FLAG{x}", confirmed=True, autonomous=True)
    state = tmp_path / "last"
    assert client.submit(1, "FLAG{x}", confirmed=True, state_path=state, now=1000)
    with pytest.raises(RuntimeError):  # cooldown
        client.submit(1, "FLAG{y}", confirmed=True, state_path=state, now=1010)
