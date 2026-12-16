# PwnPal Blind Test #3 — 16 Dec 2026

Third independent set: **12 brand-new challenges, different constructions
from blind sets #1 and #2** (no fixture or prior blind challenge reused),
run once each through
`PYTHONPATH=src python3 -m ctf_assistant.cli --json analyze <file> --challenge <name> --points 100`
with **no tuning between runs and no solver-code changes in this pass**
(the V6.2 VeToD proxy hardening landed before the run; it does not touch
the solvers). Environment: this VM — exiftool/binwalk/steghide absent,
built-in 94-word list (Kali may differ on tool-adapter cases).

Scoring: **Solved** = exact flag emitted as LIKELY. **Partial** =
correct hint/evidence a human can finish from. **Miss** = no useful
route. 3 of 12 are intentionally flagless, partial-ceiling by design
(#10 SSTI, #11 delegatecall, #12 CBC padding oracle), so flag recall
reads against the 9 flag-bearing challenges.

## Score: 3/12 solved · 5/12 partial · 4/12 miss

- **Flag-bearing: 3/9 solved**, 3 partial, 3 miss.
- **Partial-ceiling: 2/3** correct hypotheses.
- 6 candidates emitted, 2 false positives — **1 of them LIKELY**
  (#1, a template placeholder; see below).

| # | Challenge | Category | Verdict | What happened |
|---|---|---|---|---|
| 1 | Morse code + `FLAG{WORD1WORD2}` wrap instruction | crypto/misc | ⚠️ Partial | Morse visible in strings, human-decodable, but no Morse decoder — and the wrap template itself was emitted as a **LIKELY** candidate `FLAG{WORD1WORD2}`. Template suppression missed this placeholder shape. |
| 2 | Caesar shift 7 in prose | crypto | ⚠️ Partial | IC correctly monoalphabetic-like; shifted flag emitted GUESS (unknown prefix). No Caesar brute-force over prose, so exact flag not recovered. |
| 3 | JPEG EXIF ImageDescription | forensics | ✅ Solved | Exact flag LIKELY from strings, JPEG typed, no FP. |
| 4 | PDF metadata Author field | forensics | ✅ Solved | Exact flag LIKELY. Minor noise: intel 0.8 from a spurious `uart` substring ("Quarterly"). |
| 5 | SQLite DB flag row | forensics | ✅ Solved | Exact flag LIKELY from strings (typed generic binary, not SQLite). |
| 6 | Python `chr()` code-point list | misc/programming | ❌ Miss | Code-point list not recognised; no decode, no hint. |
| 7 | zlib-compressed git commit object | forensics | ❌ Miss | No zlib/gzip stream decompression of a bare object; strings are noise. (Carving handles appended archives, not raw compressed blobs.) |
| 8 | Base64 split across two DNS TXT records | crypto/OSINT | ❌ Miss | Halves extracted as tokens but never concatenated; decoder visited 24 nodes, no flag. |
| 9 | RSA Wiener (small d) | crypto | ⚠️ Partial | Wiener attack **recovered d**, but the recovered exponent was never applied to `c` — flag not decrypted/emitted. Human finishes in one line. |
| 10 | Flask SSTI source | web | ⚠️ Partial-ceiling ✓ | `render_template_string` + user-input source → SSTI hypothesis, web 0.9. |
| 11 | Solidity delegatecall proxy | blockchain | ⚠️ Partial-ceiling ✓ | Delegatecall storage-collision hypothesis correct; intel classification only 0.1. |
| 12 | AES-CBC padding-oracle description | crypto | ❌ Miss (ceiling) | Crypto 0.8 but no padding-oracle hypothesis; the IV hex was misidentified as an md5 hash. |

## What this says

Precision is mostly intact (1 wrong LIKELY, and it is a template
placeholder, not a solver near-miss), but **recall on constructions
outside the implemented families is the gap**: Morse, Caesar-in-prose,
chr-lists, raw zlib, split tokens, and padding-oracle shapes have no
detector. Strings-based forensics (EXIF/PDF/SQLite) is reliable.
The Wiener partial is the cheapest fix on the board — d is already
recovered; decrypt and emit.

## Fixes, ranked

1. **Apply recovered Wiener d to c** and emit the flag (re-encryption
   verified, like common-modulus). One-step completion of an existing solve.
2. **Template placeholder suppression**: `WORD1WORD2`-style and other
   all-caps placeholder bodies must not be LIKELY (same family as
   `FLAG{password}` / `FLAG{lat,lon}`).
3. **Caesar brute-force** over prose when IC is monoalphabetic-like
   (25 shifts, English scoring, flag-shape bonus).
4. **Morse decoder** for dot/dash token runs.
5. **Raw zlib/gzip blob decompression** in intake/forensics (bounded,
   like carving), plus git-object typing.
6. **Split-token concatenation**: adjacent base64/hex fragments in
   TXT-record / quoted-string contexts joined before decoding.
7. **chr()/code-point list** recognition in source files.
8. **Padding-oracle hypothesis** for CBC + padding-error oracle text;
   don't hash-ID an IV labelled as IV.
9. Classification nits: `uart` substring inside words; Solidity
   delegatecall should raise intel; SQLite magic typing.

Method note: challenges generated fresh for this test with known flags
under `/tmp/pwnpal-blind3/` during the run; one CLI run each, `--json`
output scored against ground truth. No solver tuning after seeing
results — fixes above are for a later version, to be validated on a
future fresh set, not this one.

## V6.3 re-run (16 Dec 2026, regression evidence)

Same 12 artifacts, after architectural confidence scoring + the ranked
fixes above (Morse, Caesar, chr-list, zlib/git, TXT reassembly, Wiener
decrypt, padding-oracle hypothesis, template suppression):

- **Flag-bearing: 8/9 solved at LIKELY** (Caesar, EXIF, PDF, SQLite,
  chr-list, git object, TXT reassembly, Wiener) **+ Morse flag
  recovered exactly at GUESS** — wrap-constructed flags are GUESS by
  design under central provenance scoring, so it does not count as a
  LIKELY solve.
- **Partial-ceiling: 3/3** (SSTI, delegatecall, padding-oracle).
- **0 false positives** (9 candidates, all exact); the template
  `FLAG{WORD1WORD2}` is suppressed, not emitted.
- Classification nits fixed: PDF intel back to 0.1 (`uart` word
  boundary), delegatecall intel 0.8, SQLite/zlib typed.

This set was tuned against, so this is regression evidence, not a
fresh blind score. Blind #1/#2 artifacts no longer exist on disk;
their cases are encoded in the 156-test suite.
