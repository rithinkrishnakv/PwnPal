# PwnPal Blind Test — 16 Dec 2026

Independent held-out test: 12 newly created challenges (not existing fixtures), known flags,
run once each through `pwnpal --json analyze <file>` with **no tuning between runs** and
no tool-code changes in this pass. Environment: this VM (exiftool/binwalk/steghide absent,
wordlist = built-in 12-word fallback; Kali has the real tools + rockyou).

Scoring: **Solved** = exact flag emitted as a LIKELY candidate. **Partial** = correct
hint/evidence a human can finish from, but exact flag not emitted as LIKELY.
**Miss** = no useful route to the flag. Nothing is CONFIRMED — by design, only a
checker/CTFd confirms.

## Score: 4/12 solved · 5/12 partial · 3/12 miss

27 flag candidates emitted, **23 false positives** (9 of them labelled LIKELY).
Precision is the weak point, not recall on easy forensics.

| # | Challenge | Category / difficulty | Verdict | What happened |
|---|---|---|---|---|
| 1 | nested-encoding `base85(hex(flag))` | crypto / medium | ✅ Solved | Exact flag LIKELY via `base85 -> hex`. +2 FP (xor/reverse garbage, 1 LIKELY). |
| 2 | xor-hex (single-byte XOR 0x37, hex) | crypto / easy | ❌ Miss | 62 decode nodes, zero candidates. Hex→XOR chain never produced/scored the plaintext. |
| 3 | hash-crack (md5 of common password) | crypto / medium | ❌ Miss | No hash identification, no wordlist crack attempt. Only candidate was the template `FLAG{password}` at LIKELY (FP). |
| 4 | png-text (tEXt chunk) | forensics / easy | ✅ Solved | Exact flag LIKELY, no FP. |
| 5 | png-appended-zip | forensics / medium | ⚠️ Partial | Embedded ZIP signature + offset found; exact flag visible in strings, but candidate was malformed `txtFLAG{...}` at GUESS. Archive not carved/extracted. |
| 6 | pcap-strings (HTTP payload) | forensics / medium | ✅ Solved | Exact flag LIKELY, PCAP parsed, no FP. |
| 7 | jwt-claim (flag in payload) | web / easy | ⚠️ Partial | JWT decoded correctly and exact flag is in the finding detail — but never promoted to the flag-candidate list (0 candidates). Web classification only 0.1. |
| 8 | elf-strings | RE / easy | ✅ Solved | Exact flag LIKELY + ELF triage — buried under **12 FP** candidates from running the decoder chain over raw binary. |
| 9 | solidity-reentrancy (no flag literal) | blockchain / medium | ⚠️ Partial | Correct reentrancy hypothesis. FP candidate `call{value:a}` (code syntax matching flag shape). |
| 10 | osint-coords | OSINT / easy | ⚠️ Partial | Coordinates extracted exactly; candidate was template `FLAG{lat,lon}` LIKELY (FP), real flag not constructed. Intel classification 0.1. |
| 11 | decoys (2 decoys + b64 real flag in prose) | misc / medium | ❌ Miss | Decoys correctly GUESS — but real base64 token inside a sentence never decoded (decoder only handles whole-input). ROT13 twins of decoys emitted LIKELY (2 FP). |
| 12 | vigenere (key length 5) | crypto / hard | ⚠️ Partial | IC correctly says polyalphabetic/Vigenere-like; no solver. Ciphertext itself emitted LIKELY (FP). |

## Failures, by root cause

1. **No token extraction from prose.** Decoder chain treats the whole file as one blob.
   A base64 token inside a sentence (real CTFs do this constantly) is missed entirely (#11).
2. **Hex→XOR chaining gap.** Single-byte XOR is claimed, but after hex-decoding the
   XOR step doesn't surface the flag (#2). Easy challenge, total miss.
3. **Flags in evidence aren't promoted.** JWT claims are decoded and printed, but the
   candidate list stays empty (#7) — a human reading JSON `flags` sees nothing.
4. **Template/placeholder flags are LIKELY FP.** `FLAG{password}`, `FLAG{lat,lon}` from
   the challenge description itself (#3, #10). Description text should be treated as
   untrusted/template-shaped.
5. **Decoder chain over raw binaries floods FP.** 12 garbage candidates on an ELF (#8),
   including non-printable bodies at LIKELY. No printable-ratio/prefix gating.
6. **Appended archives detected, not carved.** ZIP offset reported, contents not
   extracted/re-analysed (#5); flag regex also glued the preceding filename (`txtFLAG{`).
7. **No hash ID / cracking.** MD5 not identified, wordlist never tried (#3), despite
   wordlist detection existing.
8. **Code/ciphertext flag-shape FP.** Solidity `call{value:a}` (#9) and Vigenere
   ciphertext (#12) match the generic pattern; LIKELY is too generous for unknown prefixes.
9. **ROT13 twins of GUESS decoys become LIKELY** (#11) — transform of a decoy shouldn't
   gain confidence.
10. **Classification misses:** JWT → web 0.1, OSINT coords → intel 0.1 (#7, #10).

## Fixes, ranked by expected score gain

1. **Extract candidate tokens from prose** (base64/hex/JWT-shaped substrings) and run the
   decoder chain per token. Fixes #11, helps #7. Biggest real-world gain.
2. **Fix hex→XOR chaining + scoring** so decoded bytes get XOR-tried with printable/
   flag-prefix scoring. Fixes #2.
3. **Promote flags found in any finding detail** (JWT claims, strings, chunks) into the
   candidate list with source evidence; **suppress template placeholders**
   (`FLAG{password}`, `FLAG{lat,lon}`, `FLAG{...}` in description-like lines). Fixes #7, #3/#10 FP.
4. **Gate decoder chain on binaries**: skip/limit transforms on ELF/PE bodies, require
   printable ratio + known-prefix tier for LIKELY, cap candidates per artifact. Fixes #8 flood.
5. **Carve appended archives** at detected offsets and recurse into extracted files
   (existing safe-extract). Fixes #5. Also fix flag-regex left boundary (`txtFLAG{`).
6. **Hash identification + wordlist cracking** (md5/sha1/sha256 vs detected wordlist,
   bounded). Fixes #3 (on Kali/rockyou especially).
7. **Downgrade unknown-prefix candidates** from code/ciphertext contexts to GUESS;
   exclude `call{`, `function{`-style syntax. Fixes #9/#12 FP.
8. **Confidence inheritance:** transforms of GUESS/decoy candidates stay GUESS. Fixes #11 FP.
9. **Vigenere crib solver** using known `FLAG{` plaintext + key-length hint. Fixes #12.
10. **Classification signals:** JWT shape → web, coordinate pairs → intel. Cosmetic but
    affects which plugin a human reads first.

## Honest verdict

PwnPal reliably solves **easy forensics** (PNG text, PCAP, ELF strings) and
**whole-input layered encodings**, and its hints (reentrancy, coordinates, IC,
embedded-archive offset, JWT decode) are genuinely useful. It does **not** yet
reliably solve real-world-shaped challenges where the payload is embedded in prose,
behind a hex+XOR layer, or behind a hash — and candidate precision (23 FP / 27)
means a human must still triage every output. That is exactly what the
CONFIRMED/LIKELY/GUESS labelling is for, but LIKELY currently over-promises:
9 LIKELY candidates were wrong.

Method note: challenges generated fresh for this test with known flags, one CLI run
each, `--json` output scored against ground truth. No code changed in this pass.

---

## V6 re-run — 16 Dec 2026 (same 12 challenges, after hardening)

Honesty note: this is a **regression re-run on the set the fixes were tuned
against**, not a fresh blind score. A new held-out set is the real test.

**Score: 11/12 solved · 1/12 partial · 0 miss.** 15 candidates emitted,
2 false positives (both `GUESS`: the Vigenère ciphertext itself and one
unknown-prefix transform), **0 LIKELY false positives** (was 9). The two
decoy flags are emitted as `GUESS` by design and not counted as FP.
Run via `pwnpal --json analyze` per challenge, same scoring as above.

| # | Challenge | V5 | V6 | Fix that landed it |
|---|---|---|---|---|
| 1 | nested-encoding | ✅ | ✅ | — (FP garbage now gated) |
| 2 | xor-hex | ❌ | ✅ | XOR tried on printable hex-decoded node; flag-aware scoring |
| 3 | hash-crack | ❌ | ✅ | md5 ID + wordlist crack (`sunshine`), template suppressed |
| 4 | png-text | ✅ | ✅ | — |
| 5 | png-appended-zip | ⚠️ | ✅ | appended ZIP carved in memory, entry scanned |
| 6 | pcap-strings | ✅ | ✅ | — |
| 7 | jwt-claim | ⚠️ | ✅ | decoded-claim flags promoted to candidates |
| 8 | elf-strings | ✅ | ✅ | binary decoder gate: 12 FP -> 0 |
| 9 | solidity-reentrancy | ⚠️ | ⚠️ | correct hypothesis; no flag literal exists to emit |
| 10 | osint-coords | ⚠️ | ✅ | `FLAG{lat,lon}` template + extracted coordinates |
| 11 | decoys | ❌ | ✅ | prose base64 token extraction; decoys stay GUESS |
| 12 | vigenere | ⚠️ | ✅ | bounded solver recovers key `LEMON` (crib + column Caesar) |

Also landed from external review: repeating-key XOR attempt, RE ELF/PE +
web-audit FP test fixtures, and a VeToD fail-closed hole closed — stock
urllib honours `no_proxy`, which silently bypassed the proxy for localhost
targets; PwnPal now always proxies and never falls back direct
(regression-tested against a live local server: unreachable proxy, zero
direct hits). Suite: **52 passed**, ruff clean, mypy strict clean.
