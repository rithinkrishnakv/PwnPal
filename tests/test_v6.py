"""V6 hardening tests: blind-test failures + external-review test depth."""
import base64
import hashlib
import io
import json
import struct
import threading
import urllib.error
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from ctf_assistant.decoders import (
    crack_hashes,
    decoder_chain,
    extract_tokens,
    vigenere_candidates,
    xor_multibyte_candidates,
)
from ctf_assistant.engine import analyze, classify
from ctf_assistant.flags import find_flags
from ctf_assistant.models import Artifact, Confidence
from ctf_assistant.plugins.forensics import carve_archives
from ctf_assistant.plugins.reverse import parse_elf, parse_pe
from ctf_assistant.plugins.web import audit_source
from ctf_assistant.vetod import VeToDConfig


def flags_of(artifact: Artifact) -> list:
    findings, _ = analyze(artifact, "T", 100)
    return [f for fd in findings for f in fd.flags]


# ------------------------------------------------------------- decoders
def test_prose_token_extraction():
    token = base64.b64encode(b"FLAG{real_one_not_decoy}").decode()
    text = f"FLAG{{decoy_one}} FLAG{{fake_flag_here}} not_this: {token} good luck"
    assert token.encode() in extract_tokens(text.encode())
    flags = flags_of(Artifact("c.txt", text=text))
    by_value = {f.value: f.confidence for f in flags}
    assert by_value["FLAG{real_one_not_decoy}"] is Confidence.LIKELY
    assert by_value["FLAG{decoy_one}"] is Confidence.GUESS
    # ROT13 twins of decoys must not appear at all
    assert not any("qrplbl" in v or "snxr" in v for v in by_value)


def test_hex_then_xor_chain():
    flag = b"FLAG{xor_is_not_encryption}"
    data = bytes(b ^ 0x37 for b in flag).hex().encode()
    flags, _ = decoder_chain(data)
    assert [(f.value, f.chain) for f in flags] == [
        ("FLAG{xor_is_not_encryption}", ("hex", "xor:0x37"))]


def test_multibyte_xor_crib_and_english():
    key = b"KEY!"
    pt = b"FLAG{multi_byte_xor_works_here} and some english text follows here ok"
    ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(pt))
    results = xor_multibyte_candidates(ct)
    assert results and results[0][1] == pt
    # longer key, plain English, no crib
    key2 = b"secretkey"
    pt2 = (b"the quick brown fox jumps over the lazy dog and then runs away "
           b"from the hunter in the forest near the river")
    ct2 = bytes(b ^ key2[i % len(key2)] for i, b in enumerate(pt2))
    results2 = xor_multibyte_candidates(ct2)
    assert results2 and b"quick brown fox" in results2[0][1]


def test_vigenere_solve_with_hint_and_prose():
    flag = "FLAG{vigenere_classical}"
    key = "LEMON"
    ct, ki = "", 0
    for ch in flag:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            ct += chr((ord(ch) - base + ord(key[ki % 5]) - 65) % 26 + base)
            ki += 1
        else:
            ct += ch
    results = vigenere_candidates(ct + "\nkey length 5, classical cipher")
    assert results and results[0][0] == "LEMON"
    assert flag in results[0][1]


def test_hash_crack_all_algos_and_template_flag():
    for algo, pw in (("md5", "sunshine"), ("sha1", "monkey"),
                     ("sha256", "dragon")):
        digest = hashlib.new(algo, pw.encode()).hexdigest()
        cracked = crack_hashes(f"{algo}: {digest}")
        assert cracked == [{"algo": algo, "digest": digest, "password": pw}]
    digest = hashlib.md5(b"sunshine").hexdigest()
    flags = flags_of(Artifact("c.txt", text=f"md5: {digest}\nflag format FLAG{{password}}"))
    assert any(f.value == "FLAG{sunshine}" and f.confidence is Confidence.GUESS
               for f in flags)  # constructed: V6.3
    assert not any(f.value == "FLAG{password}" for f in flags)


def test_template_and_code_syntax_suppressed():
    text = ("FLAG{password} FLAG{lat,lon} FLAG{...} call{value:a} "
            "function{do_thing} inner.txtFLAG{appended_zip_found}")
    values = [f.value for f in find_flags(text)]
    assert values == ["FLAG{appended_zip_found}"]


def test_binary_decoder_gate_no_fp_flood():
    data = Path("/bin/true").read_bytes() + b"\x00FLAG{elf_strings_reveal}\x00"
    flags, _ = decoder_chain(data)
    assert [f.value for f in flags] == ["FLAG{elf_strings_reveal}"]


# ------------------------------------------------------------- forensics
def _png() -> bytes:
    def chunk(t: bytes, d: bytes) -> bytes:
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IEND", b""))


def test_carve_appended_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.txt", "FLAG{appended_zip_found}")
    data = _png() + buf.getvalue()
    notes, flags = carve_archives(data)
    assert any("carved ZIP" in n and "inner.txt" in n for n in notes)
    assert [f.value for f in flags] == ["FLAG{appended_zip_found}"]
    assert any(f.value == "FLAG{appended_zip_found}"
               for f in flags_of(Artifact("c.png", data)))


def test_carve_refuses_traversal_and_symlink_entries():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../evil.txt", "FLAG{evil_traversal}")
        info = zipfile.ZipInfo("link.txt")
        info.external_attr = 0o120777 << 16
        zf.writestr(info, "/etc/passwd")
        zf.writestr("ok.txt", "FLAG{safe_entry}")
    notes, flags = carve_archives(_png() + buf.getvalue())
    assert sum("refused unsafe" in n for n in notes) == 2
    assert [f.value for f in flags] == ["FLAG{safe_entry}"]


# ------------------------------------------------------------- promotion
def test_jwt_flag_promoted_to_candidates():
    def enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    token = f"{enc({'alg': 'none'})}.{enc({'flag': 'FLAG{jwt_payload_not_secret}'})}."
    flags = flags_of(Artifact("c.txt", text=token))
    assert any(f.value == "FLAG{jwt_payload_not_secret}"
               and f.confidence is Confidence.LIKELY for f in flags)
    assert classify(Artifact("c.txt", text=token))["web"] >= 0.8


def test_osint_coords_template_construction():
    text = "Photo near 9.9816, 76.2999 at sunrise. Flag is FLAG{lat,lon}."
    flags = flags_of(Artifact("c.txt", text=text))
    assert any(f.value == "FLAG{9.9816,76.2999}"
               and f.confidence is Confidence.GUESS for f in flags)  # constructed: V6.3
    assert classify(Artifact("c.txt", text=text))["intel"] >= 0.8


# ------------------------------------------------------------- RE fixtures
def _elf(bits: int = 64, endian: str = "<", e_type: int = 3,
         machine: int = 62, gnu_stack_flags: int = 6, relro: bool = True) -> bytes:
    data = bytearray(512)
    data[:4] = b"\x7fELF"
    data[4] = 2 if bits == 64 else 1
    data[5] = 1 if endian == "<" else 2
    struct.pack_into(endian + "HH", data, 16, e_type, machine)
    if bits == 64:
        struct.pack_into(endian + "QQQ", data, 24, 0x1050, 64, 0)
        struct.pack_into(endian + "HH", data, 54, 56, 2)
    else:
        struct.pack_into(endian + "III", data, 24, 0x8048000, 52, 0)
        struct.pack_into(endian + "HH", data, 42, 32, 2)
    phoff = 64 if bits == 64 else 52
    phentsize = 56 if bits == 64 else 32
    struct.pack_into(endian + "II", data, phoff, 0x6474E551, gnu_stack_flags)
    if relro:
        struct.pack_into(endian + "II", data, phoff + phentsize, 0x6474E552, 4)
    return bytes(data)


def test_elf_variants():
    notes = "\n".join(parse_elf(_elf()))
    assert "ELF64" in notes and "PIE: yes" in notes and "RELRO segment: yes" in notes
    notes = "\n".join(parse_elf(_elf(bits=32, endian=">", e_type=2, machine=40,
                                     gnu_stack_flags=7, relro=False)))
    assert "ELF32" in notes and "big-endian" in notes and "ARM" in notes
    assert "exec stack" in notes and "RELRO segment: no" in notes
    assert parse_elf(b"\x7fELF" + b"\x00" * 10) == ["not an ELF"]
    assert parse_elf(b"hello world, not a binary at all.....") == ["not an ELF"]


def _pe(magic: int = 0x20B, dll_chars: int = 0x40 | 0x100 | 0x4000,
        sections: tuple[bytes, ...] = (b".text", b".rdata")) -> bytes:
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", data, 0x84, 0x8664, len(sections))
    struct.pack_into("<H", data, 0x94, 240)
    struct.pack_into("<H", data, 0x98, magic)
    struct.pack_into("<H", data, 0x98 + 70, dll_chars)
    for i, name in enumerate(sections):
        off = 0x98 + 240 + i * 40
        data[off:off + len(name)] = name
    return bytes(data)


def test_pe_variants():
    notes = "\n".join(parse_pe(_pe()))
    assert "PE32+" in notes and "ASLR(dynamic base): yes" in notes
    assert "NX: yes" in notes and "CFG: yes" in notes and ".rdata" in notes
    notes = "\n".join(parse_pe(_pe(magic=0x10B, dll_chars=0, sections=(b".text",))))
    assert "PE32" in notes and "ASLR(dynamic base): no" in notes
    assert "NX: no" in notes and "CFG: no" in notes
    assert parse_pe(b"MZ" + b"\x00" * 100)[-1] == "missing PE signature"
    assert parse_pe(b"not a pe at all") == ["not a PE"]


# ------------------------------------------------------------- web FP fixtures
def test_web_audit_benign_page_low_noise():
    html = ("<html><body><h1>Welcome</h1><p>Our SELECT committee meets "
            "weekly. Call us about templates and forms.</p>"
            "<a href='/about'>About</a></body></html>")
    notes = audit_source(html)
    joined = "\n".join(notes)
    assert "SQL string building" not in joined
    assert "hardcoded secret" not in joined
    assert "template/eval sink" not in joined


def test_web_audit_cookie_flags_complete_vs_missing():
    good = audit_source("Set-Cookie: s=x; HttpOnly; Secure; SameSite=Lax")
    assert not any("cookie missing flags" in n for n in good)
    bad = audit_source("Set-Cookie: s=x; Path=/")
    assert any("cookie missing flags: HttpOnly, Secure, SameSite" in n for n in bad)


def test_web_audit_solidity_call_is_not_a_flag():
    sol = ('contract Vault{ function withdraw() public { '
           '(bool ok,)=msg.sender.call{value:a}(""); require(ok); } }')
    flags = flags_of(Artifact("Vault.sol", text=sol))
    assert not any("call{" in f.value or "pnyy{" in f.value for f in flags)


# ------------------------------------------------------------- VeToD fail-closed
def test_vetod_no_proxy_refuses(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CTF_VETOD_PROXY", raising=False)
    with pytest.raises(RuntimeError, match="web fetch refused"):
        VeToDConfig.from_env().fetch("http://127.0.0.1:9/")
    with pytest.raises(RuntimeError, match="invalid CTF_VETOD_PROXY"):
        VeToDConfig("not-a-proxy").fetch("http://example.com/")


def test_vetod_unreachable_proxy_never_falls_back_direct():
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"direct hit")

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/challenge"
        # Proxy port 9 (discard, closed): fetch must error via the proxy,
        # and the target must see zero direct hits.
        with pytest.raises((urllib.error.URLError, OSError)):
            VeToDConfig("http://127.0.0.1:9").fetch(url, timeout=5)
        assert hits == []
    finally:
        server.shutdown()
        thread.join(timeout=5)
