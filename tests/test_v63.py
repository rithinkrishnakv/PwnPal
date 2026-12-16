"""V6.3: architectural confidence + blind-#3 coverage families."""
from __future__ import annotations

import base64
import hashlib
import zlib
from dataclasses import replace

from ctf_assistant.decoders import (
    caesar_candidates,
    chr_list_decode,
    decoder_chain,
    git_object_body,
    morse_decode,
    txt_reassembly,
    zlib_decode,
)
from ctf_assistant.engine import analyze
from ctf_assistant.flags import (
    dedupe_candidates,
    find_flags,
    is_template_flag,
    make_flag,
    score_flag,
)
from ctf_assistant.models import Artifact, Confidence, FlagCandidate
from ctf_assistant.rsa_checks import rsa_findings


def _flags(data: bytes) -> list[FlagCandidate]:
    flags, _ = decoder_chain(data)
    return flags


# --- central confidence architecture -------------------------------------

def test_template_placeholders_suppressed() -> None:
    for value in ("FLAG{WORD1WORD2}", "FLAG{word1_word2}", "FLAG{part1part2}",
                  "FLAG{YOUR_FLAG_HERE}", "FLAG{insert_flag_here}",
                  "FLAG{password}", "FLAG{lat,lon}", "FLAG{XXXX}",
                  "FLAG{example_flag}"):
        assert is_template_flag(value), value
        assert find_flags(f"wrap as {value}") == []
    # Real all-caps / vocab bodies are not placeholders.
    for value in ("FLAG{MORSECODE}", "FLAG{secret_key}", "FLAG{wordsmith}"):
        assert not is_template_flag(value), value


def test_constructed_and_weak_never_likely() -> None:
    for origin in ("constructed", "weak-solve"):
        candidate = make_flag("FLAG{assembled_value}", origin=origin)
        assert candidate is not None
        assert candidate.confidence is Confidence.GUESS
        assert candidate.origin == origin
    literal = make_flag("FLAG{assembled_value}")
    assert literal is not None and literal.confidence is Confidence.LIKELY
    assert score_flag("FLAG{WORD1WORD2}") is None


def test_dedupe_final_gate_downgrades_handbuilt_likely() -> None:
    # A plugin that hand-builds LIKELY constructed/template candidates
    # cannot leak them: dedupe re-scores centrally.
    rogue = [
        FlagCandidate("FLAG{built_from_parts}", Confidence.LIKELY,
                      ("rogue",), "", "constructed"),
        FlagCandidate("FLAG{WORD1WORD2}", Confidence.LIKELY, ("rogue",)),
        FlagCandidate("FLAG{thin_margin}", Confidence.LIKELY,
                      ("rogue",), "", "weak-solve"),
    ]
    kept = dedupe_candidates(rogue)
    assert [f.value for f in kept] == ["FLAG{built_from_parts}",
                                       "FLAG{thin_margin}"]
    assert all(f.confidence is Confidence.GUESS for f in kept)


def test_engine_promotion_cannot_upgrade_constructed() -> None:
    # Hash-crack template construction is echoed in notes; promotion must
    # not re-emit it as an observed literal at LIKELY.
    digest = hashlib.md5(b"sunshine").hexdigest()
    artifact = Artifact("hash.txt",
                        text=f"md5: {digest}\nformat FLAG{{password}}")
    findings, _ = analyze(artifact, "hash")
    flags = [f for finding in findings for f in finding.flags]
    built = [f for f in flags if f.value == "FLAG{sunshine}"]
    assert len(built) == 1
    assert built[0].confidence is Confidence.GUESS
    assert built[0].origin == "constructed"


def test_coords_construction_is_guess() -> None:
    artifact = Artifact(
        "osint.txt",
        text="photo at 10.52000, 76.23000 format FLAG{lat,lon}")
    findings, _ = analyze(artifact, "osint")
    flags = [f for finding in findings for f in finding.flags]
    built = [f for f in flags if f.value == "FLAG{10.52000,76.23000}"]
    assert len(built) == 1
    assert built[0].confidence is Confidence.GUESS


# --- Morse / Caesar / chr / zlib-git / TXT --------------------------------

def test_morse_decode_and_wrap_is_constructed_guess() -> None:
    text = ("Signal log:\n..-. .-.. .- --. / -- --- .-. ... . -.-. --- -.. .\n"
            "Wrap the decoded words as FLAG{WORD1WORD2}.")
    assert morse_decode(text) == ["FLAG MORSECODE"]
    flags = _flags(text.encode())
    assert [(f.value, f.confidence) for f in flags] == [
        ("FLAG{MORSECODE}", Confidence.GUESS)]
    assert flags[0].origin == "constructed"
    assert not any(f.value == "FLAG{WORD1WORD2}" for f in flags)


def test_morse_prose_dashes_do_not_trigger() -> None:
    assert morse_decode("well - known - fact - here - today") == []


def test_caesar_prose_exact_literal_likely() -> None:
    text = ("Aol tllapun tvclk av khdu. MSHN{jhlzhy_zhshk_khfz} "
            "Alss uvivkf hivba aol nhyklu nhal.")
    candidates = caesar_candidates(text)
    assert candidates and candidates[0][0] == 7
    flags = _flags(text.encode())
    assert [(f.value, f.confidence) for f in flags] == [
        ("FLAG{caesar_salad_days}", Confidence.LIKELY)]


def test_caesar_plain_english_no_candidate() -> None:
    text = ("The meeting moved to dawn. Tell nobody about the garden gate "
            "or the silver key under the mat near the river bridge.")
    assert caesar_candidates(text) == []


def test_chr_list_variants() -> None:
    assert chr_list_decode("DATA = [70, 76, 65, 71, 123, 120, 125]") == \
        [b"FLAG{x}"]
    assert chr_list_decode("bytes([0x46, 0x4c, 0x41, 0x47])") == [b"FLAG"]
    assert chr_list_decode("chr(70)+chr(76)+chr(65)+chr(71)") == [b"FLAG"]
    flags = _flags(b"DATA = [70, 76, 65, 71, 123, 99, 104, 114, 125]")
    assert flags[0].value == "FLAG{chr}"
    assert flags[0].confidence is Confidence.LIKELY


def test_zlib_git_object() -> None:
    body = b"author x\n\nFLAG{committed_forever}\n"
    raw = zlib.compress(b"commit " + str(len(body)).encode() + b"\x00" + body)
    inflated = zlib_decode(raw)
    assert inflated is not None
    assert git_object_body(inflated) == ("commit", body)
    flags = _flags(raw)
    assert flags[0].value == "FLAG{committed_forever}"
    assert flags[0].confidence is Confidence.LIKELY
    assert "zlib-git-commit" in flags[0].chain


def test_dns_txt_reassembly() -> None:
    payload = base64.b64encode(b"FLAG{txt_record_treasure}").decode()
    zone = (f'@ IN TXT "v=spf1 -all"\n_srv IN TXT "{payload[:16]}"\n'
            f'_srv2 IN TXT "{payload[16:]}"\n')
    assert txt_reassembly(zone.encode()) == [payload.encode()]
    flags = _flags(zone.encode())
    assert flags[0].value == "FLAG{txt_record_treasure}"
    assert flags[0].confidence is Confidence.LIKELY
    assert flags[0].chain == ("txt-reassembly", "base64")


# --- RSA Wiener applies d ---------------------------------------------------

def test_wiener_applies_d_to_c() -> None:
    # Small-d RSA: p, q primes, d tiny, e = d^-1 mod phi.
    p, q, d = 1000003, 1000033, 7
    n, phi = p * q, (p - 1) * (q - 1)
    e = pow(d, -1, phi)
    m = int.from_bytes(b"FLAG{wiener}", "big")
    # m must be < n; use a short flag body instead.
    m = int.from_bytes(b"hi!", "big")
    c = pow(m, e, n)
    notes = rsa_findings(f"n = {n}\ne = {e}\nc = {c}")
    assert any("Wiener" in note and "d=7" in note for note in notes)
    assert any("plaintext='hi!'" in note for note in notes)


def test_padding_oracle_note_and_iv_not_hash() -> None:
    artifact = Artifact(
        "cbc.txt",
        text=("AES-CBC, no key. The server answers only 'padding ok' or "
              "'padding error'.\niv = 26786d017ae99cfe2178f46744424e37\n"
              "ciphertext = 657a3e294361b11824c2d930c72b0477de319310d68f8c8f"))
    findings, _ = analyze(artifact, "cbc")
    detail = "\n".join(f.detail for f in findings)
    assert "padding-oracle hypothesis" in detail
    assert "hash in text: 26786d01" not in detail


def test_origin_survives_replace_and_dict() -> None:
    candidate = make_flag("FLAG{x_y}", origin="constructed")
    assert candidate is not None
    assert replace(candidate, chain=("a",)).origin == "constructed"
    assert candidate.to_dict()["origin"] == "constructed"
