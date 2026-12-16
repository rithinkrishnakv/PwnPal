"""V7 generalisation regression fixtures.

Six improvement areas from blind set #4, each closed as a class:
recursive container unwrapping, fuzzy RSA labels, Morse robustness,
ROT47, affine, Brainfuck, XXE — plus direct unit tests for
parse_rsa / intake / forensics (the thin-coverage modules the
coverage audit flagged) and OSINT handle noise suppression.
"""
from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import tarfile
import zipfile
import zlib

from ctf_assistant.decoders import (
    affine_candidates,
    brainfuck_extract,
    brainfuck_run,
    decoder_chain,
    morse_decode,
    morse_wrap_value,
    rot47_text,
)
from ctf_assistant.engine import analyze
from ctf_assistant.intake import identify, unwrap_containers
from ctf_assistant.models import Artifact
from ctf_assistant.plugins.forensics import carve_archives, png_text, zip_listing
from ctf_assistant.plugins.intel import intel_notes
from ctf_assistant.plugins.web import audit_source
from ctf_assistant.rsa_checks import parse_rsa, rsa_findings


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _tar(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _flags(artifact: Artifact) -> dict[str, str]:
    findings, _report = analyze(artifact, "test", 100)
    return {f.value: f.confidence.value
            for finding in findings for f in finding.flags}


# --- 1. Generic recursive container unwrapping ---------------------------

def test_unwrap_tar_gz_members_with_chain() -> None:
    data = gzip.compress(_tar({"inner/note.txt": b"hello"}))
    members, notes = unwrap_containers(data)
    assert notes == []
    chains = [m.chain for m in members]
    assert ("gzip", "tar", "inner/note.txt") in chains


def test_unwrap_nested_any_order() -> None:
    # zip -> tar.gz -> zip -> flag: no format gets its own walker.
    inner = _zip({"a.txt": b"FLAG{nested_any_order}"})
    middle = gzip.compress(_tar({"inner.zip": inner}))
    outer = _zip({"x.tar.gz": middle})
    members, _notes = unwrap_containers(outer)
    leaf = [m for m in members if m.name == "a.txt"]
    assert leaf and leaf[0].data == b"FLAG{nested_any_order}"
    assert leaf[0].chain == ("zip", "x.tar.gz", "gzip", "tar",
                              "inner.zip", "zip", "a.txt")
    assert _flags(Artifact("outer.zip", outer))["FLAG{nested_any_order}"] == "LIKELY"


def test_unwrap_all_stream_formats() -> None:
    payload = b"FLAG{stream_formats}"
    for blob in (gzip.compress(payload), zlib.compress(payload),
                 bz2.compress(payload), lzma.compress(payload)):
        members, _notes = unwrap_containers(blob)
        assert any(m.data == payload for m in members)


def test_unwrap_bz2_tar_and_xz_zip() -> None:
    tar_bz2 = bz2.compress(_tar({"n.txt": b"FLAG{tar_bz2}"}))
    assert _flags(Artifact("x.tar.bz2", tar_bz2))["FLAG{tar_bz2}"] == "LIKELY"
    xz_zip = lzma.compress(_zip({"n.txt": b"FLAG{xz_zip}"}))
    assert _flags(Artifact("x.zip.xz", xz_zip))["FLAG{xz_zip}"] == "LIKELY"


def test_unwrap_appended_archive_carved() -> None:
    data = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 + _zip({"s.txt": b"FLAG{appended}"})
    members, _notes = unwrap_containers(data)
    assert any(m.name == "s.txt" and m.chain[0].startswith("carve-zip@")
               for m in members)


def test_unwrap_refuses_traversal_symlink_hardlink() -> None:
    evil_zip = _zip({"../evil.txt": b"FLAG{evil}", "ok.txt": b"fine"})
    members, notes = unwrap_containers(evil_zip)
    assert [m.name for m in members] == ["ok.txt"]
    assert any("refused unsafe" in n for n in notes)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        link = tarfile.TarInfo("link.txt")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
        hard = tarfile.TarInfo("hard.txt")
        hard.type = tarfile.LNKTYPE
        hard.linkname = "link.txt"
        tf.addfile(hard)
        info = tarfile.TarInfo("real.txt")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"real"))
    members, notes = unwrap_containers(buf.getvalue())
    assert [m.name for m in members] == ["real.txt"]
    assert any("refused symlink" in n for n in notes)
    assert any("refused hardlink" in n for n in notes)


def test_unwrap_bomb_and_depth_and_count_caps() -> None:
    bomb = gzip.compress(b"\x00" * 5_000_000)
    members, notes = unwrap_containers(bomb)
    assert members == []
    assert any("bomb guard" in n or "cap" in n for n in notes)

    nested = b"FLAG{deep}"
    for _ in range(10):
        nested = gzip.compress(nested)
    members, notes = unwrap_containers(nested, max_depth=3)
    assert all(m.data != b"FLAG{deep}" for m in members)
    assert any("depth cap" in n for n in notes)

    many = _zip({f"f{i}.txt": f"content {i}".encode() for i in range(20)})
    members, notes = unwrap_containers(many, max_members=5)
    assert len(members) == 5
    assert any("member-count cap" in n for n in notes)


def test_decoder_chain_unwraps_base64_container() -> None:
    import base64
    blob = base64.b64encode(gzip.compress(_tar({"n.txt": b"FLAG{b64_targz}"})))
    flags, _nodes = decoder_chain(blob)
    assert [(f.value, f.confidence.value) for f in flags] == [
        ("FLAG{b64_targz}", "LIKELY")]


def test_intake_identify_new_formats() -> None:
    assert identify(bz2.compress(b"x")) == "bzip2"
    assert identify(lzma.compress(b"x")) == "xz"
    assert identify(_tar({"a.txt": b"x"})) == "tar archive"


# --- 2. Fuzzy RSA label parsing ------------------------------------------

def _rsa_pair() -> tuple[int, int, int, int, int, int]:
    p, q = 2**89 - 1, 2**107 - 1  # Mersenne primes; n >> message
    n = p * q
    m = int.from_bytes(b"FLAG{fuzzy}", "big")
    return n, 17, pow(m, 17, n), 257, pow(m, 257, n), m


def test_parse_rsa_canonical_still_works() -> None:
    assert parse_rsa("n=3233 e=3 c=27") == {"n": 3233, "e": 3, "c": 27}


def test_parse_rsa_json_relabelled_common_modulus() -> None:
    n, e1, c1, e2, c2, _m = _rsa_pair()
    text = json.dumps({"modulus_n": n, "exponent_a": e1, "ciphertext_a": c1,
                       "exponent_b": e2, "ciphertext_b": c2})
    vals = parse_rsa(text)
    assert (vals["n"], vals["e1"], vals["c1"], vals["e2"], vals["c2"]) == \
        (n, e1, c1, e2, c2)
    assert any("FLAG{fuzzy}" in note for note in rsa_findings(text))


def test_parse_rsa_synonym_shapes() -> None:
    n, e1, c1, _e2, _c2, _m = _rsa_pair()
    for text in (
        f"mod = {n}\npub_exp = {e1}\nenc_msg = {c1}",
        f"RSA modulus: {n}\npublic exponent: {e1}\nencrypted: {c1}",
        f'{{"N": {n}, "E": {e1}, "C": {c1}}}'.replace('"N"', "n")
        .replace('"E"', "e").replace('"C"', "c"),
        f"n = {n}\nexponent_first = {e1}\nciphertext_first = {c1}",
    ):
        vals = parse_rsa(text)
        assert vals.get("n") == n and vals.get("e") == e1, text
        assert vals.get("c") == c1, text


def test_parse_rsa_value_shape_disambiguation() -> None:
    # A big value labelled exponent is not an exponent; a small value
    # labelled ciphertext is not a ciphertext.
    n, _e1, c1, _e2, _c2, _m = _rsa_pair()
    vals = parse_rsa(f"modulus = {n}\nexponent = {c1}\nciphertext = 42")
    assert "e" not in vals or vals["e"] != c1
    assert vals.get("c") != 42


def test_parse_rsa_no_rsa_no_invention() -> None:
    assert parse_rsa("the answer is 42 and mode = 7") == {}


# --- 3. Morse robustness ---------------------------------------------------

def test_morse_wrap_underscores_lowercase_ellipsis() -> None:
    text = ("Transmission:\n... .. --. -. .- .-.. / .... .- .-. -... --- .-. "
            "/ ....- ..---\nWrap the decoded words joined by underscores, "
            "lowercase, as FLAG{...}.")
    assert morse_decode(text) == ["SIGNAL HARBOR 42"]
    assert morse_wrap_value(text, "SIGNAL HARBOR 42") == \
        "FLAG{signal_harbor_42}"
    flags = _flags(Artifact("m.txt", text=text))
    assert flags == {"FLAG{signal_harbor_42}": "GUESS"}


def test_morse_unicode_and_separators() -> None:
    assert morse_decode("•− −••• −•−• −•• •") == ["ABCDE"]
    assert morse_decode(".- -... | -.-. -.. .") == ["AB CDE"]
    assert morse_decode(".- -...   -.-. -.. .") == ["AB CDE"]
    assert morse_decode("well - known - fact - here - today") == []


# --- 4. ROT47 / affine / Brainfuck -----------------------------------------

def test_rot47_roundtrip_and_chain() -> None:
    assert rot47_text(rot47_text("FLAG{x}")) == "FLAG{x}"
    flags, _nodes = decoder_chain(b"Encoded: u{pvLC@Ecf0?@E0C@E`bN")
    assert [(f.value, f.confidence.value) for f in flags] == [
        ("FLAG{rot47_not_rot13}", "LIKELY")]


def test_affine_solve_and_twin_pruned() -> None:
    cands = affine_candidates("HLIM{ihhwvc_swfrcp_npcigu} (affine, a b unknown)")
    assert cands and cands[0][2] == "FLAG{affine_cipher_breaks}"
    flags = _flags(Artifact("a.txt",
                            text="Ciphertext: HLIM{ihhwvc_swfrcp_npcigu} "
                                 "(affine cipher, a and b unknown)"))
    assert flags == {"FLAG{affine_cipher_breaks}": "LIKELY"}


def test_brainfuck_bounded_interpreter() -> None:
    program = "+" * 72 + "." + "+" * 29 + "."  # H e
    assert brainfuck_extract(f"Program:\n{program}") == program
    assert brainfuck_run(program) == b"He"
    assert brainfuck_run("+[>+<-]>.") == b"\x01"
    assert brainfuck_run("+[]") is None          # step cap, never hangs
    assert brainfuck_run("<+.") is None          # pointer bounds
    assert brainfuck_extract("hello world this is prose.") is None
    flags = _flags(Artifact(
        "bf.txt",
        text="Program:\n" + "+" * 70 + ".---.+++++++..+++."))  # FLAG-ish start
    assert all(v in ("LIKELY", "GUESS") for v in flags.values())


# --- 5. XXE ----------------------------------------------------------------

def test_xxe_hypothesis_and_safe_config() -> None:
    vuln = ("<?php $doc = new DOMDocument(); "
            "$doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);")
    assert any("XXE hypothesis" in n for n in audit_source(vuln))
    safe = "<?php $doc->loadXML($xml, LIBXML_NONET);"
    notes = audit_source(safe)
    assert not any("XXE hypothesis" in n for n in notes)
    assert any("XXE less likely" in n for n in notes)
    assert any("XXE hypothesis" in n for n in audit_source(
        "tree = etree.parse(f, parser=etree.XMLParser(resolve_entities=True))"))


# --- 6. OSINT handle noise + forensics units -------------------------------

def test_osint_handle_noise_suppressed() -> None:
    assert intel_notes("Encoded: u{pvLC@Ecf0?@E0C@E`bN") == []
    assert any("@somehandle" in n
               for n in intel_notes("contact @somehandle please"))


def test_forensics_units_direct() -> None:
    assert zip_listing(_zip({"a.txt": b"12345"})) == ["a.txt (5 bytes)"]
    assert zip_listing(b"not a zip") == []
    notes, flags = carve_archives(b"junk" + _zip({"i.txt": b"FLAG{carved}"}))
    assert [f.value for f in flags] == ["FLAG{carved}"]
    assert any("carved ZIP" in n for n in notes)
    assert png_text(b"\x89PNG\r\n\x1a\n") == []
