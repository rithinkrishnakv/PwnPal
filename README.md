<div align="center">

![PwnPal](assets/pwnpal-banner.png)

# ♟️ PwnPal

### Your pawn, your pal — evidence-labelled flags

**Offline-first universal CTF assistant.** Drop in a challenge file, text,
ZIP, binary, or source — PwnPal classifies it, runs hypothesis-driven
checks across crypto, forensics, web, RE/pwn, and intel, and reports
findings with honest confidence labels.

[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-178%20passed-brightgreen)](#tests)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-zero-success)](pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-yellow)](LICENSE)
[![Version](https://img.shields.io/badge/version-7.0.0-purple)](CHANGELOG.md)

</div>

> **Nothing is `CONFIRMED` until a checker or CTFd accepts it.**
> Every flag candidate is labelled `CONFIRMED` / `LIKELY` / `GUESS`,
> decoys are forced to `GUESS`, and guesses are never submitted.

![PwnPal CLI](assets/cli-banner.png)

## Quick start

```bash
git clone https://github.com/rithinkrishnakv/PwnPal.git
cd PwnPal
pip install -e .
pwnpal analyze 'RkxBR3tkZW1vfQ==' --challenge Demo --points 100
```

No install? Zero runtime dependencies — run it straight from source:

```bash
PYTHONPATH=src python3 -m ctf_assistant.cli analyze challenge.zip --out report.md
```

## What it does

| Category | Coverage |
|---|---|
| 🔐 Crypto / encoding | Bounded decoder chaining (depth ≤4): base64/32/58/85, hex, URL, ROT13, reverse, single + repeating-key XOR, bounded Vigenère solve — flag checked after **every** step, full chain recorded, encoded tokens extracted from prose. Hash ID + wordlist cracking (md5/sha1/sha256, bounded), index of coincidence, RSA small-e + Wiener + common-modulus (Bézout, verified by re-encryption), AES-ECB repeated-block detector, optional RsaCtfTool detection. Thin-margin solver keys downgrade flags to GUESS — LIKELY stays honest. Morse (wrap-robust), Caesar/affine brute-force, ROT47, Brainfuck (bounded interpreter), chr() lists, zlib/git objects, split DNS TXT reassembly. RSA parameters parsed fuzzily — any labelling (`modulus_n`/`exponent_a`/…) scored by key tokens + value shape, not a synonym list |
| 🔎 Forensics / stego | Magic bytes, entropy, SHA256, strings, embedded signatures, PNG text chunks, ZIP listing, PCAP summary. **Generic recursive container unwrapping**: zip/tar/tar.gz/gzip/zlib/bz2/xz nested in any order (appended archives carved too), every member re-fed through the full classify/plugin pipeline — bounded by depth/count/size/expansion-ratio, traversal/symlink/hardlink-safe, in-memory. Safe ZIP extraction (zip-slip / symlink / size guards). Adapters for exiftool, binwalk, steghide — allowlisted, no shell, timeouts, version detection, golden-output parsers |
| 🌐 Web | Offline source/header audit: HTML comments, JS endpoints, forms, SQL/SSTI/IDOR/XXE hypotheses incl. PHP superglobal→SQL taint and XML entity-expansion configs, secret signals, JWT decode-only (never forged), cookie flags. `pwnpal probe` = GET-only through your VeToD scope proxy, exact host allowlist, rate-limited |
| ♟️ RE / Pwn | Pure-Python ELF/PE static triage: arch, PIE/NX/RELRO/ASLR/CFG, sections, strings, suspicious APIs, canary check, pwntools scaffold generator. **Binaries are never executed** |
| 🧭 Intel | OSINT public-artifact extraction (incl. DMS coordinates → decimal) + checklist (no facial recognition, no doxxing), Solidity patterns (reentrancy, `tx.origin`, delegatecall…), AI/ML signals (pickle = code exec, never loaded), hardware/IoT hints (UART/SPI/I2C/JTAG) |
| 🏁 Competition | CTFd pull (`/api/v1/challenges`), team board with owner/status/timer/handoff, autonomous / assisted / learning modes, plugin SDK with entry-point discovery |

## Commands

```bash
pwnpal analyze <text|file|zip> --challenge Name --points 100   # investigate
pwnpal analyze challenge.zip --extract-dir ./work --out report.md
pwnpal tools                    # detect exiftool / binwalk / steghide
pwnpal wordlist                 # $CTF_WORDLIST → rockyou.txt → built-in
pwnpal learn crypto             # category playbook
pwnpal board add|update|list|handoff|timer
pwnpal scaffold-plugin myplugin
pwnpal probe https://challenge.example --scope-host challenge.example
CTFD_TOKEN=... pwnpal ctfd-pull https://ctf.example
pwnpal verify-evidence <challenge> <genesis-hash>
```

Display flags work before or after the subcommand. On a real terminal you
get the mascot banner, cards, classification bars, and confidence badges;
pipes/CI stay plain automatically. `--plain` = classic Markdown report,
`--json` = pure machine-readable JSON, `--no-color` / `NO_COLOR=1` kill
ANSI, `--color always` forces the pretty UI for screenshots.

## Evidence you can trust

- **Per-challenge hash-chain** in SQLite (genesis = input SHA256) —
  tamper-evident write-ups, verifiable with `verify-evidence`.
- **Confidence labels everywhere, scored centrally** — every candidate
  declares provenance (`literal` / `constructed` / `weak-solve`) and one
  flag-engine function decides the label: only an exact observed/decoded
  literal may be `LIKELY`; template placeholders (`FLAG{WORD1WORD2}`) are
  suppressed, flags assembled from parts (wrap + decoded words, format +
  cracked password/coords) and thin-margin solver output are `GUESS`,
  decoys are `GUESS`, only a checker makes it `CONFIRMED`. Dedupe
  re-scores every candidate as a final gate, so no plugin can leak a
  hand-built `LIKELY`.
- **CTFd submit is guarded**: requires `--i-verified`, typing `SUBMIT`,
  and a 30s cooldown. Autonomous mode cannot submit. Token comes from
  the `CTFD_TOKEN` environment variable only — never stored or logged.

## Safety & ethics

Use PwnPal only on challenges and systems you're authorized to test.

- Untrusted executables are **never auto-run**; RE/pwn is static triage.
- External tools run from an allowlist with fixed argv (no shell),
  timeouts, and output caps.
- Web probing is GET-only, rate-limited, and only through your
  [VeToD](https://github.com/rithinkrishnakv/vetod) scope proxy.
  Honest caveat: VeToD enforces domain scope (exact/wildcard,
  fail-closed), per-target rate limits, and evidence logging — it has
  **no** method/path/IP/port allowlists, and PwnPal builds no second proxy.
  PwnPal's side is fail-closed too: no proxy = no fetch, `no_proxy`
  never bypasses, target names are resolved by the proxy only (DNS
  rebinding cannot steer a direct connection — there is none), and
  redirects to internal hosts (any IP encoding), bad schemes,
  https→http downgrades, or out-of-scope hosts are refused.
- OSINT is public-source only: no facial recognition, no doxxing.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest -q        # 178 passed
ruff check src tests       # clean
mypy src                   # strict, clean
```

Verified live on Kali Linux against all supported challenge types
(crypto, forensics, web, RE, blockchain, OSINT, AI/ML, hardware) —
see [KALI_TEST_WRITEUP.md](KALI_TEST_WRITEUP.md). Independent blind test
(12 held-out challenges): V5 scored 4/12 solved; after V6 hardening the
same set re-runs at **11/12 solved, 1 partial, 0 LIKELY false positives**
— see [BLIND_TEST.md](BLIND_TEST.md) (note: the re-run set is the one
the fixes were tuned against, so treat it as regression evidence, not a
fresh blind score). A second, fresh held-out set scored 6/12 at V6.0;
V6.1 (confidence honesty + coverage) re-runs it at **8/12 solved —
8/9 flag-bearing, 3/3 partial-ceiling hypotheses, 0 LIKELY false
positives** — see [BLIND_TEST_V6_FRESH.md](BLIND_TEST_V6_FRESH.md).
A third fresh set (new constructions: Morse, Caesar, EXIF/PDF/SQLite,
chr-lists, git objects, split TXT records, Wiener, SSTI/delegatecall/
padding-oracle ceilings) scored **3/9 flag-bearing solved, 2/3
partial-ceiling, 1 LIKELY false positive** at V6.2; after V6.3
(architectural confidence scoring + those decoder families) the same
set re-runs at **8/9 solved at LIKELY plus the Morse flag recovered
exactly at GUESS (wrap-constructed, by design), 3/3 partial-ceiling,
zero false positives** — regression evidence on a tuned-against set,
not a fresh blind score; see [BLIND_TEST_3.md](BLIND_TEST_3.md).
A fourth, deliberately variant-heavy set (relabelled RSA JSON, Morse
wrap wording, nested tar.gz, Brainfuck/ROT47/affine/XXE families)
scored **1/8 flag-bearing solved, 3/4 partial-ceiling, 0 LIKELY false
positives** at V6.3 — precision held, recall broke on surface
variation. V7 (generalisation: recursive container unwrapping, fuzzy
RSA parsing, decoder families, XXE) re-runs it at **6/8 solved at
LIKELY plus 2 exact at GUESS (constructed DMS/Morse, by design),
4/4 partial-ceiling, zero false positives** — regression evidence on
the tuned-against set; see [BLIND_TEST_4.md](BLIND_TEST_4.md).

## Roadmap

| Version | Scope | Status |
|---|---|---|
| V1 | Crypto/forensics MVP, CTFd, evidence chain | ✅ Done |
| V2 | Web audit + VeToD probes | ✅ Done |
| V3 | RE/Pwn static triage | ✅ Done |
| V4 | OSINT / blockchain / AI-ML / hardware hints | ✅ Done |
| V5 | Modes, team board, plugin SDK, mascot CLI | ✅ Done |
| V6 | Blind-test hardening: prose tokens, XOR/Vigenère/hash solvers, carving, FP gating, VeToD fail-closed | ✅ Done |
| V6.1 | Confidence honesty (thin-margin GUESS), prose gating, RSA common-modulus, ECB detector, PHP SQLi, DMS coords | ✅ Done |
| V6.2 | VeToD proxy security: guarded redirects, internal-host parsing, rebinding/no_proxy tests; blind set #3 | ✅ Done |
| V6.3 | Architectural confidence: central provenance scoring (constructed/weak never LIKELY, templates suppressed); Morse/Caesar/chr-list/zlib-git/TXT-reassembly decoders, Wiener decrypt | ✅ Done |
| V7 | Generalisation & coverage: recursive container unwrapping, fuzzy RSA parsing, Morse/ROT47/affine/Brainfuck, XXE, OSINT-noise fix | ✅ Done |
| V8 | Optional free/local AI provider — fully usable without | 🔭 Future |

## Limitations (honest)

Web/RE/OSINT/blockchain/AI/hardware coverage is **hypothesis-level**:
evidence for a human to validate, not automated exploitation. No binary
execution or crash triage, no active web exploitation beyond rate-limited
GET probes via VeToD, repeating-key XOR / Vigenère solvers are bounded
attempts (short keys, English/crib scoring — not guaranteed), hash
cracking is wordlist-only, the
steghide adapter reads info but doesn't crack, and address checks are
format-only. PwnPal makes you faster and keeps your evidence honest —
it doesn't pretend a guess is a solve.

## License

[MIT](LICENSE) © Rithin Krishna K V
