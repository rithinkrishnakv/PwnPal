# PwnPal V6 Fresh Held-Out Blind Test — 16 Dec 2026

Second blind set: **12 brand-new challenges, different constructions from the
first blind set** (no fixture or prior blind challenge reused), known flags
where a flag exists, run once each through
`PYTHONPATH=src python3 -m ctf_assistant.cli --json analyze <file> --challenge <name> --points 100`
with **no tuning between runs and no tool-code changes in this pass**.
Environment: this VM — exiftool/binwalk/steghide absent, wordlist = built-in
94-word fallback (Kali has the real tools + rockyou, so tool-adapter and
hash-crack cases may score differently there).

Scoring (same as `BLIND_TEST.md`): **Solved** = exact flag emitted as a
LIKELY candidate. **Partial** = correct hint/evidence a human can finish
from, exact flag not emitted as LIKELY. **Miss** = no useful route.
Nothing is CONFIRMED — by design, only a checker/CTFd confirms.

## Score: 6/12 solved · 2/12 partial · 4/12 miss

10 flag candidates emitted, **4 false positives, only 1 of them LIKELY**
(the near-miss XOR flag in #2; the other 3 are GUESS). Precision held up
far better than the first blind run (23 FP / 9 LIKELY FP); recall on
unfamiliar constructions is the gap now.

| # | Challenge | Category / difficulty | Verdict | What happened |
|---|---|---|---|---|
| 1 | base32-in-prose | crypto / easy | ✅ Solved | Exact flag LIKELY via `prose-token -> base32`, no FP. Prose token extraction generalises beyond base64. |
| 2 | repeating-XOR, 12-byte key, hex, English prefix | crypto / hard | ⚠️ Partial | Solver found key length and 11/12 key bytes (`s3cr3oK3y!X9` vs `s3cr3tK3y!X9`); emitted `FLAG{i3p34t1ng_x0i_l0ng_k3y}` at **LIKELY** — two characters wrong. Human-fixable, but a wrong LIKELY is exactly what the label must not do. |
| 3 | AES-ECB repeated blocks, no key | crypto / medium | ❌ Miss | No ECB/repeated-block detection at all. Only generic IC hint. Partial was expected and not delivered. |
| 4 | tar.gz appended to JPEG | forensics / medium | ✅ Solved | Exact flag LIKELY via `carve-gzip@91`; embedded gzip offset reported, archive carved and scanned. Generalises the PNG+ZIP carve fix to JPEG+tar.gz. |
| 5 | WAV LIST/INFO metadata | forensics / easy | ✅ Solved | Exact flag LIKELY from strings, RIFF/WAV typed correctly, no FP. |
| 6 | SQLi PHP login source | web / easy | ❌ Miss | No web finding at all; web classification 0.1. The interpolated `$_POST` → `mysqli_query` pattern produced no SQLi hypothesis. |
| 7 | IDOR Flask source | web / easy | ⚠️ Partial | Correct hypothesis: "IDOR if object ids come from client", web classification 0.9. No flag literal exists; that is the expected ceiling. Minor FP: `@app` extracted as an OSINT handle. |
| 8 | PE32+ strings | RE / easy | ✅ Solved | Exact flag LIKELY, PE triage (machine/sections/ASLR/NX/CFG, suspicious APIs), zero FP. Binary gating holds on PE too. |
| 9 | RSA common modulus (e1=17, e2=65537) | crypto / hard | ❌ Miss | RSA checks only report "RsaCtfTool: not installed". Common-modulus shape (one `n`, two `e`/`c` pairs) not recognised, no solver, no hint. |
| 10 | sha256 crack (`dragon`) | crypto / medium | ✅ Solved | Exact flag LIKELY via `hash-crack:sha256` from the 94-word built-in list. +1 GUESS FP (`GLAI{dasraasd}` via a spurious Vigenère solve of the prose). |
| 11 | JWT alg=none, flag claim | web / easy | ✅ Solved | Exact flag LIKELY via `jwt-claims`; header/claims decoded, web classification 0.8, no FP. |
| 12 | DMS coordinates → decimal flag | OSINT / medium | ❌ Miss | DMS coordinates not extracted (intel classification 0.1), template not constructed. Worse: decoder chain ran repeating-XOR over the prose and emitted 2 GUESS FP (`FLAA{latolo7}`, `FIAG{ltt,lon}`). |

## What generalised, what didn't

**Generalised from the V6 fixes:** prose token extraction (base32, not just
base64), archive carving (JPEG+tar.gz, not just PNG+ZIP), binary FP gating
(PE as clean as ELF), hash cracking (sha256, not just md5), JWT claim
promotion (alg=none token). The 11/12 regression score was not pure
overfitting — the mechanisms transfer to new constructions in the same
families.

**Did not generalise / not covered:**

1. **Web source audit is pattern-thin.** Flask `request.args` IDOR fires,
   but PHP `$_POST` interpolation into SQL produces nothing and web
   classification stays 0.1. Source-audit heuristics are the weakest
   category in this set (1 partial, 1 miss, both easy).
2. **Crypto solvers stop at the implemented list.** ECB repeated-block
   detection and RSA common modulus are standard CTF shapes with no
   detector, solver, or even a named hint. RSA checks currently amount to
   small-e/Wiener plus an RsaCtfTool presence note.
3. **Repeating-XOR solver can be confidently wrong.** 11/12 key bytes
   right still emitted LIKELY with a corrupted flag. Near-miss candidates
   whose body breaks the flag charset pattern (`i3p34t1ng` is plausible
   leetspeak, so charset alone won't catch it) need a confidence penalty
   when key-column scores are marginal.
4. **OSINT extraction is decimal-only.** DMS coordinates are a common
   real-world format; extraction and the `FLAG{lat,lon}` construction both
   missed, and the decoder chain filled the vacuum with GUESS noise.
5. **Decoder chain still runs on plain prose** (#10, #12 GUESS FP). GUESS
   labelling contains the damage, but Vigenère/XOR solves of ordinary
   sentences are pure noise.

## Fixes, ranked by expected score gain

1. **Web source patterns:** PHP superglobals (`$_GET/$_POST/$_REQUEST`)
   flowing into SQL strings/`mysqli_query`, plus classification signals
   for PHP source. Fixes #6, hardens the weakest category.
2. **ECB repeated-block detector:** split hex/base64 ciphertext into
   16-byte blocks, report repeats as an ECB hypothesis. Cheap, fixes #3
   to partial.
3. **RSA common-modulus solver:** parse `n/e1/c1/e2/c2` (and generic
   two-pair) shapes, Bézout + modular inverse. Fixes #9 outright.
4. **XOR-solver confidence:** downgrade to GUESS when any key column's
   winning margin is thin, or emit top-2 candidates per weak column.
   Fixes the #2 wrong-LIKELY (the only LIKELY FP in this run).
5. **DMS coordinate extraction + conversion** feeding the existing
   `FLAG{lat,lon}` template construction. Fixes #12.
6. **Prose gating for solvers:** don't run Vigenère/repeating-XOR solves
   on text that reads as ordinary sentences with no ciphertext-shaped
   token. Removes #10/#12 GUESS noise.

## Honest verdict

On genuinely fresh constructions PwnPal V6 solves **half** the set
outright (6/12), with precision intact (1 wrong LIKELY out of 10
candidates) — a real improvement over the first blind run's 4/12 with
9 LIKELY FP, and the V6 mechanisms demonstrably transfer within their
families. The remaining misses are coverage holes, not precision
failures: web source heuristics, ECB/RSA-variant crypto, and DMS OSINT
simply have no detector yet. The one trust-relevant failure is #2: a
near-miss XOR solve labelled LIKELY. Everything else wrong was labelled
GUESS, which is the labelling system doing its job.

Method note: challenges generated fresh for this test with known flags
(3 of 12 intentionally flagless, partial-ceiling: #3, #6, #7), one CLI
run each, `--json` output scored against ground truth. No code changed
in this pass. Challenge files and raw JSON outputs were generated under
`/tmp/pwnpal-fresh/` during the run.

## V6.1 re-run (same fresh set, fixes tuned against it — regression evidence)

**8/12 solved · 4/12 partial · 0 miss.** 9 candidates, 1 FP (the XOR
near-miss, now **GUESS**), **0 LIKELY FP**.

Ceiling-aware scoring (3 of 12 are intentionally flagless,
partial-ceiling by design — #3 ECB, #6 SQLi, #7 IDOR — so recall
should be read against the 9 flag-bearing challenges):

- **Flag-bearing: 8/9 solved** (only #2 repeating-XOR unsolved; its
  near-miss flag is now honestly GUESS via thin-margin downgrade).
- **Partial-ceiling: 3/3** correct hypotheses (ECB repeated blocks,
  PHP SQLi taint, IDOR), web/intel/crypto classification correct.
- Prose GUESS noise (#10 Vigenere-of-sentences, #12 XOR-of-prose)
  eliminated by solver prose gating.
- New solves: #9 RSA common modulus (Bezout, re-encryption verified),
  #12 DMS -> `FLAG{10.52000,76.23000}`.

Regression set (first blind set) unchanged: **11/12 solved + 1
partial-ceiling, 0 LIKELY FP** (1 GUESS FP: the Vigenere ciphertext
itself; decoys GUESS by design, not counted).
