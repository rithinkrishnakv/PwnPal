"""V6.1 tests: confidence honesty, prose gating, RSA/ECB/PHP/DMS coverage."""
import re

from ctf_assistant.decoders import (
    decoder_chain,
    ecb_notes,
    looks_like_prose,
    vigenere_candidates,
    xor_multibyte_candidates,
)
from ctf_assistant.engine import analyze, classify
from ctf_assistant.models import Artifact, Confidence
from ctf_assistant.plugins.intel import intel_notes, parse_dms_coordinates
from ctf_assistant.plugins.web import audit_source
from ctf_assistant.rsa_checks import common_modulus, rsa_findings


def flags_of(artifact: Artifact) -> list:
    findings, _ = analyze(artifact, "T", 100)
    return [f for fd in findings for f in fd.flags]


# ------------------------------------------------- 1. confidence honesty
def test_xor_thin_margin_downgrades_to_guess():
    # Fresh blind #2 shape: 12-byte key, one column won by a thin margin
    # and wrong. The near-miss flag must be GUESS, never LIKELY.
    key = b"s3cr3tK3y!X9"
    pt = (b"Intercepted message follows. FLAG{r3p34t1ng_x0r_l0ng_k3y} "
          b"and the rest of this plaintext is ordinary english prose that "
          b"keeps going for a while to give the columns something to chew")
    ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(pt))
    results = xor_multibyte_candidates(ct)
    assert results
    # Whatever it solved, a thin-margin solve is marked weak...
    text = "hex blob:\n" + ct.hex()
    flags = flags_of(Artifact("c.txt", text=text))
    for flag in flags:
        if any(step.endswith("~weak") for step in flag.chain):
            assert flag.confidence is Confidence.GUESS
            assert "thin" in flag.evidence
    # ...and no wrong flag is LIKELY.
    assert not any(f.confidence is Confidence.LIKELY
                   and f.value != "FLAG{r3p34t1ng_x0r_l0ng_k3y}"
                   for f in flags)


def test_xor_strong_columns_stay_likely():
    key = b"KEY!"
    pt = b"FLAG{multi_byte_xor_works_here} and some english text follows here ok"
    ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(pt))
    results = xor_multibyte_candidates(ct)
    assert results and results[0][1] == pt and results[0][3] is False


def test_vigenere_weak_flag_is_guess_not_likely():
    # Short flag, unknown key shifts brute-forced on a generic body:
    # margin is thin, so even a correct-looking flag stays GUESS.
    flag = "FLAG{zzzz_qqqq_xxxx}"
    key = "LEMONKEY"
    ct, ki = "", 0
    for ch in flag:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            ct += chr((ord(ch) - base + ord(key[ki % len(key)]) - 65) % 26 + base)
            ki += 1
        else:
            ct += ch
    results = vigenere_candidates(ct + "\nclassical cipher, key length 8")
    for _k, plain, _s, weak in results:
        if "FLAG{" in plain:
            assert weak or plain == flag
    flags = flags_of(Artifact("c.txt", text=ct + "\nclassical cipher, key length 8"))
    assert not any(f.confidence is Confidence.LIKELY and f.value != flag
                   for f in flags)


def test_vigenere_crib_strong_stays_likely():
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
    flags = flags_of(Artifact("c.txt", text=ct + "\nkey length 5, classical cipher"))
    assert any(f.value == flag and f.confidence is Confidence.LIKELY
               for f in flags)


# ------------------------------------------------- 2. prose gating
def test_no_solver_fp_on_plain_prose():
    prose = ("Photo was taken at the harbour near sunrise. Flag format: "
             "FLAG{lat,lon} with decimal degrees to 5 decimal places.")
    flags, _ = decoder_chain(prose.encode())
    assert flags == []
    prose2 = ("Admin password hash (sha256) is withheld. "
              "Flag format: FLAG{password}")
    flags2, _ = decoder_chain(prose2.encode())
    assert flags2 == []


def test_looks_like_prose():
    assert looks_like_prose(b"the flag format is decimal degrees with care")
    assert not looks_like_prose(b"275b06524201225012013a4b1c440d52551b3313")
    assert not looks_like_prose(b"QPMU{itkqbrci_ozndwuqnw}")


def test_prose_token_still_solved_despite_gate():
    import base64
    token = base64.b64encode(b"FLAG{token_in_prose_still_works}").decode()
    text = f"the flag is hidden in this token {token} good luck with it"
    flags = flags_of(Artifact("c.txt", text=text))
    assert any(f.value == "FLAG{token_in_prose_still_works}"
               and f.confidence is Confidence.LIKELY for f in flags)


# ------------------------------------------------- 3. RSA common modulus
def test_rsa_common_modulus_solve():
    # Small primes are fine for the algebra; verification is exact.
    p, q = 2**61 - 1, 2**89 - 1  # Mersenne primes; n >> message
    n = p * q
    m = int.from_bytes(b"FLAG{cm_test}", "big")
    e1, e2 = 17, 65537
    text = (f"n = {n}\ne1 = {e1}\nc1 = {pow(m, e1, n)}\n"
            f"e2 = {e2}\nc2 = {pow(m, e2, n)}")
    assert common_modulus(n, e1, pow(m, e1, n), e2, pow(m, e2, n)) == m
    notes = "\n".join(rsa_findings(text))
    assert "common-modulus" in notes and "FLAG{cm_test}" in notes
    flags = flags_of(Artifact("c.txt", text=text))
    assert any(f.value == "FLAG{cm_test}" and f.confidence is Confidence.LIKELY
               for f in flags)


def test_rsa_common_modulus_rejects_mismatched():
    p, q = 2**61 - 1, 2**89 - 1
    n = p * q
    m1 = int.from_bytes(b"FLAG{one}", "big")
    m2 = int.from_bytes(b"FLAG{two}", "big")
    assert common_modulus(n, 17, pow(m1, 17, n), 65537, pow(m2, 65537, n)) is None


# ------------------------------------------------- 4. ECB detector
def test_ecb_repeated_blocks_detected():
    block = "aabbccddeeff00112233445566778899"
    other = "deadbeefcafebabe0123456789abcdef"
    text = f"Cipher: AES, mode unknown. Ciphertext hex:\n{block}{other}{block}{block}"
    notes = ecb_notes(text)
    assert notes and "AES-ECB hypothesis" in notes[0]
    assert classify(Artifact("c.txt", text=text))["crypto"] == 0.8
    flags = flags_of(Artifact("c.txt", text=text))
    assert flags == []  # hypothesis only, no invented flag


def test_ecb_no_repeat_no_note():
    text = "hex: " + "".join(f"{i:032x}" for i in range(1, 8))
    assert ecb_notes(text) == []
    # Padding-only repeats do not count.
    text2 = "hex: " + "00" * 16 * 4 + "11" * 16
    assert ecb_notes(text2) == []


# ------------------------------------------------- 5. PHP SQLi
PHP_SQLI = """<?php
$user = $_POST['username'];
$pass = $_POST['password'];
$q = "SELECT * FROM users WHERE username = '$user' AND password = '$pass'";
$res = mysqli_query($conn, $q);
if (mysqli_num_rows($res) > 0) { echo 'welcome'; }
?>"""

PHP_PREPARED = """<?php
$user = $_POST['username'];
$stmt = $conn->prepare("SELECT * FROM users WHERE username = ?");
$stmt->bind_param("s", $user);
$stmt->execute();
?>"""


def test_php_sqli_detected_and_classified():
    notes = "\n".join(audit_source(PHP_SQLI))
    assert "SQL injection hypothesis" in notes
    assert "PHP user input source" in notes
    assert classify(Artifact("login.php", text=PHP_SQLI))["web"] == 0.9
    findings, _ = analyze(Artifact("login.php", text=PHP_SQLI), "T", 100)
    assert any("SQL injection" in f.detail for f in findings)


def test_php_prepared_statement_not_flagged():
    notes = "\n".join(audit_source(PHP_PREPARED))
    assert "SQL injection hypothesis" not in notes


def test_php_direct_superglobal_concat():
    php = "<?php $r = mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $_GET['id']);"
    assert "SQL injection hypothesis" in "\n".join(audit_source(php))


# ------------------------------------------------- 6. DMS coordinates
def test_dms_parse_and_construct():
    text = ("Photo was taken at 10°31'12.0\"N 76°13'48.0\"E. "
            "Flag format: FLAG{lat,lon} with decimal degrees to 5 decimal places.")
    assert parse_dms_coordinates(text) == [(10.52, 76.23)]
    flags = flags_of(Artifact("c.txt", text=text))
    assert any(f.value == "FLAG{10.52000,76.23000}"
               and f.confidence is Confidence.GUESS for f in flags)  # constructed: V6.3
    assert classify(Artifact("c.txt", text=text))["intel"] >= 0.8
    assert any("DMS" in n for n in intel_notes(text))


def test_dms_south_west_and_decimal_minutes():
    pairs = parse_dms_coordinates("33°51'54\"S 151°12'35\"E")
    assert pairs and abs(pairs[0][0] + 33.865) < 1e-9
    pairs2 = parse_dms_coordinates("10°31.2'N 76°13.8'E")
    assert pairs2 == [(10.52, 76.23)]
    assert parse_dms_coordinates("10°75'00\"N 76°13'48\"E") == []
    assert parse_dms_coordinates("no coordinates here at all") == []


def test_handle_decorator_not_osint():
    notes = "\n".join(intel_notes("@app.route('/x')\ndef x(): pass"))
    assert "@app" not in notes
    assert re.search(r"OSINT handle", "\n".join(intel_notes("ping @someuser99 ok")))
