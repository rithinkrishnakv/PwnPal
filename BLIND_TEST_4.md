# PwnPal Blind Test #4 + Coverage Audit — 16 Dec 2026

Fourth independent set: **12 fresh constructions**, variants of the
RSA/ECB/SQLi/DMS/confidence families plus new families (Brainfuck,
ROT47, nested tar.gz, affine, XXE). Generated with known ground truth
under `/tmp/pwnpal-blind4/`, run once each through
`PYTHONPATH=src python3 -m ctf_assistant.cli --json analyze <file> --challenge <name> --points 100`
with **no tuning between runs and no code changes in this pass**.
Environment: this VM — exiftool/binwalk/steghide absent, built-in
94-word list (Kali may differ on tool-adapter cases).

Scoring: **Solved** = exact flag emitted as LIKELY. **Partial** =
exact flag at GUESS (constructed, by design) or correct
hint/evidence a human can finish from. **Miss** = no useful route.
4 of 12 are intentionally flagless, partial-ceiling by design
(#2 ECB, #3 SQLi, #4 prepared-statement negative control, #12 XXE),
so flag recall reads against the 8 flag-bearing challenges.

## Score: 1/12 solved · 4/12 partial · 7/12 miss

- **Flag-bearing: 1/8 solved**, 1 partial (exact at GUESS), 6 miss.
- **Partial-ceiling: 3/4** correct (ECB ✓, SQLi ✓, prepared-safe
  correctly not flagged ✓, XXE ✗).
- 3 candidates emitted, 1 false positive — **0 LIKELY FP** (the FP is
  the affine ciphertext itself at GUESS; the other two candidates are
  exact: XOR at LIKELY, DMS at GUESS).
- Confidence honesty held: nothing wrong was labelled LIKELY, and
  the constructed DMS flag was held at GUESS. Recall, not precision,
  is the gap — and this set was deliberately variant-heavy (label
  changes, format changes, new families), so it is not comparable
  head-to-head with blind #2/#3 scores.

| # | Challenge | Category | Verdict | What happened |
|---|---|---|---|---|
| 1 | RSA common modulus, JSON labels (`modulus_n`/`exponent_a`/`ciphertext_a`…), e=17/257 | crypto | ❌ Miss | Shape not recognised — parser expects `n`/`e1`/`c1` labels or tuple pairs. Only "RsaCtfTool: not installed". The Bezout solver itself was not reached; this is a parsing-generalisation gap, not a maths gap. |
| 2 | AES-ECB repeated blocks, base64 | crypto | ⚠️ Partial-ceiling ✓ | Repeated blocks [0,2,5]×3, [1,4]×2 detected in base64 → ECB hypothesis. Generalises from hex. |
| 3 | PHP PDO SQLi, `$_GET` concatenated into `->query()` | web | ⚠️ Partial-ceiling ✓ | SQLi taint hypothesis correct, web 0.9. Generalises beyond mysqli. |
| 4 | PHP PDO prepared statement (negative control) | web | ⚠️ Partial-ceiling ✓ | Correctly **not** flagged: "prepared statement present -> SQLi less likely". No FP. |
| 5 | DMS S/W decimal-minutes `33°51.5'S 151°12.6'W`, 5dp template | OSINT | ⚠️ Partial | Exact `FLAG{-33.85833,-151.21000}` at **GUESS** (constructed, by design). S/W signs and decimal-minutes both handled. |
| 6 | Morse variant, wrap instruction `FLAG{...}` | crypto/misc | ❌ Miss | No Morse decode emitted, no candidate. The V6.3 Morse path did not fire on this shape (words joined by underscores, lowercase, ellipsis template) — variant fragility in the newest decoder. |
| 7 | Repeating XOR (9-byte key) over long English, base64 in prose | crypto | ✅ Solved | Exact flag LIKELY via prose-token → base64 → xor-multi, key recovered. Confidence calibration held on a fresh key. |
| 8 | Brainfuck program printing the flag | misc/programming | ❌ Miss | No Brainfuck/esolang detection. |
| 9 | ROT47-encoded flag | crypto | ❌ Miss | No ROT47 transform; spurious OSINT handles (`@E0C`) from the ciphertext. |
| 10 | tar.gz containing base64 note | forensics | ❌ Miss | Typed gzip, zlib stream decompressed (10240 bytes) but tar members not walked/scanned — inner base64 never reached. Carving handles appended archives, not nested tar contents. |
| 11 | Affine cipher (a,b unknown), flag-shaped ciphertext | crypto | ❌ Miss | No affine solver; ciphertext itself emitted at GUESS (the set's only FP, correctly not LIKELY). |
| 12 | PHP XXE (`LIBXML_NOENT \| LIBXML_DTDLOAD`) | web | ❌ Miss (ceiling) | Web 0.9 but no XXE hypothesis — web source heuristics cover SQLi/SSTI/IDOR, not XML entity loading. |

## What this says

The V6.1–V6.3 families generalise **within their exact shapes**
(ECB base64, PDO SQLi, prepared-negative, DMS S/W decimal-minutes,
XOR base64) and confidence honesty is now robust (0 LIKELY FP across
a variant-heavy set). They do **not** yet generalise across
**surface relabelling** (RSA JSON keys, Morse wrap wording) or
**container nesting** (tar members), and whole standard families
remain absent (Brainfuck, ROT47, affine, XXE). Fixes ranked:

1. **RSA label synonyms** in `parse_rsa` (`modulus*`, `exponent*`,
   `ciphertext*`, JSON shapes) — cheapest, solver already verified.
2. **Morse trigger robustness** — decode dot/dash runs regardless of
   wrap-template wording; emit constructed GUESS.
3. **Tar member walking** in forensics (bounded, like ZIP listing +
   carve caps), scanning member contents through the decoder chain.
4. **ROT47 + affine** transforms in the decoder chain (affine:
   12×26 brute force with flag-shape/English scoring, weak-margin
   GUESS like Caesar).
5. **XXE hypothesis** in web audit (`loadXML` + `NOENT`/`DTDLOAD`,
   `simplexml_load_*`, `XMLReader` entity flags).
6. **Brainfuck/esolang** detection + bounded interpreter (step cap,
   no I/O) — lower priority, rarer in real sets.
7. Suppress OSINT handle extraction inside encoded-looking tokens
   (#9 noise).

## Coverage audit (static, 16 Dec 2026)

`coverage`/`pytest` are not installed on this VM, so this is a
line-count + name-mention audit, not executed-line coverage.
Mentioned-in-tests counts public defs whose name appears in the test
suite; plugins are also exercised indirectly via `engine.analyze`
integration tests, so unmentioned ≠ untested — it flags where direct
unit tests are absent.

- **Source: 4,197 lines. Tests: 1,477 lines (8 files, 100 test
  functions). Test/source ratio 0.35.**
- Largest modules: `decoders.py` 952, `cli.py` 476, `flags.py` 300,
  `ui.py` 316, `vetod.py` 256, `plugins/web.py` 230,
  `plugins/forensics.py` 199, `plugins/intel.py` 185.

| Module | Lines | Public defs mentioned in tests | Notes |
|---|---:|---|---|
| decoders.py | 952 | 14/22 | Biggest file; solvers tested via chain/blind cases, helpers (`xor_candidates`, IC, printable ratio) indirect only |
| cli.py | 476 | 3/6 | Commands via subprocess/main; parser construction indirect |
| ui.py | 316 | 10/19 | Banner/cards tested; paint/heading helpers indirect |
| flags.py | 300 | 5/11 | Central scoring tested; twin-prune helpers indirect |
| vetod.py | 256 | 6/9 | Strongest ratio: 287-line dedicated test file (72 tests) |
| plugins/web.py | 230 | 5/10 | audit/probe/JWT direct; plugin protocol indirect |
| plugins/forensics.py | 199 | 2/10 | Carve direct; pcap/png/zip/strings via integration only |
| plugins/intel.py | 185 | 3/7 | DMS/OSINT via integration |
| engine.py | 162 | 2/2 | Integration hub, well exercised |
| plugins/reverse.py | 159 | 4/9 | ELF/PE parsers direct |
| rsa_checks.py | 149 | 3/5 | `parse_rsa` itself not directly unit-tested — matches blind #4 miss #1 |
| adapters.py | 129 | 5/7 | Golden fixtures; live `run_adapter` untested (tools absent here) |
| sdk.py | 113 | 4/6 | Discovery/scaffold tested |
| board.py | 91 | 10/10 | Fully mentioned |
| models.py | 89 | 7/10 | Dataclasses |
| intake.py | 82 | 1/4 | Only zip-slip direct; `identify`/`load_artifact` integration only — matches tar-nesting miss |
| ctfd.py | 63 | 3/3 | Guard/cooldown tested with fakes |
| evidence.py | 60 | 4/4 | Hash-chain tested |
| wordlist.py | 45 | 1/2 | Detection tested, iteration indirect |

Untested/thin areas ranked: (1) `rsa_checks.parse_rsa` label
variants, (2) forensics container walking (tar/pcap/png direct
fixtures), (3) live tool adapters (needs Kali), (4) decoder helper
units vs integration-only, (5) CLI parser edge cases. Test growth
has kept pace in count (34 → 156 tests over V6–V6.3 per changelog;
100 test functions, many parametrized) but is concentrated in
vetod/decoders/flags — the newest coverage families (web heuristics,
intel, forensics containers) are where blind misses now cluster.

Method note: challenges generated fresh for this test with known
flags under `/tmp/pwnpal-blind4/`; one CLI run each, `--json` output
scored against ground truth. No solver tuning after seeing results
and no code changes in this pass — fixes above are for a later
version, to be validated on a future fresh set, not this one.

## V7 re-run (16 Dec 2026, regression evidence)

Same 12 artifacts, same scoring, after the V7 generalisation fixes
(recursive container unwrapping, fuzzy RSA parsing, Morse wrap
robustness, ROT47/affine/Brainfuck, XXE, OSINT handle suppression):

**6/12 solved · 6/12 partial · 0 miss. Flag-bearing 6/8 at LIKELY
plus 2 exact at GUESS (DMS/Morse constructed, by design);
partial-ceiling 4/4; 0 false positives, 0 wrong LIKELY.**
(was 1/12, 4/12, 7/12; 1/8 flag-bearing, 3/4 ceiling, 1 FP.)

Every former miss now produces the exact flag or correct hypothesis:
RSA JSON labels solve via fuzzy parsing, Morse wrap wording assembles
at GUESS, tar.gz members are walked recursively, Brainfuck/ROT47/
affine decode to exact LIKELY literals, XXE hypothesis fires, and the
ROT47 OSINT-handle noise is gone. This is a re-run on the set the
fixes were tuned against — regression evidence, not a fresh blind
score. Blind set #3 re-run unchanged (8/9 LIKELY + Morse exact
GUESS, 3/3 ceiling, 0 FP): no corpus regression.
