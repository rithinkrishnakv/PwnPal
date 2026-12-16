# PwnPal — Universal CTF Assistant Plan
Budget: ₹0. Offline-first, optional AI later. No paid APIs/services.

## Vision
Input challenge → classify → hypotheses → safe tool execution → evidence → verified flag candidate or next steps. Modes: Autonomous, Assisted, Learning.

## Principles
- Evidence over guesses; label CONFIRMED / LIKELY / GUESS, challenge name + points always.
- Sandbox untrusted files/binaries; never auto-run executables on host, no destructive actions, network only to challenge URL with rate limits.
- Reproducible: every finding stores command/script, input hash, output, timestamp.
- Modular plugins per category; core works without AI.

## Stack (free)
Python 3.11+, stdlib-only runtime (argparse CLI, SQLite evidence store; zero runtime dependencies as shipped), pytest/ruff/mypy for dev. Optional local web UI / AI provider are V8-future, not present.
Tools if present (detect, don't require): file, strings, exiftool, binwalk, tshark, foremost, steghide, zsteg, john/hashcat, ghidra/radare2, gdb/pwntools, z3, sqlmap/nmap (authorized CTF only), ffmpeg, tshark, volatility3.

## Architecture
1. Intake: text, files, ZIP (safe extract, zip-slip guard), URL, hashes/encoded strings; SHA256 inventory.
2. Fingerprint/classify: magic bytes, extensions, entropy, strings, metadata, URL/source signals; multi-label scores.
3. Hypothesis engine: rule packs generate ranked hypotheses with cost/risk/expected evidence.
4. Tool runner: allowlisted commands, timeouts, resource caps, captured stdout/stderr, no shell injection.
5. Evidence store: SQLite + artifacts folder; findings, failed attempts, scripts.
6. Flag engine: regex formats, entropy/context scoring, decode chains, verification hooks; never claim guess as solved.
7. Report: Markdown/HTML writeup, solved/unsolved board, paste-ready teammate handoff.

## MVP (V1)
CLI: `ctf analyze <path|text|url>`
- Intake + classification
- Crypto/encoding: Base64/32/58/85, hex, ROT/Caesar, XOR single/multi-byte, Vigenere hints, hash ID, RSA weak-parameter checks (small e, common modulus, Wiener where safe)
- Forensics/stego: metadata, strings, embedded files, ZIP/PNG/JPEG/WAV checks, PCAP summary
- Web recon: headers, robots, source comments, common paths (rate-limited), JWT decode (no forging by default)
- Misc/programming: decode chains, regex extraction, script scaffolds
- Evidence report + flag candidates

## Roadmap
V2 Web deep — DONE 16 Dec: source audit, JWT decode, VeToD GET probes.
V3 RE/Pwn — DONE 16 Dec: ELF/PE static triage, scaffold, never executes.
V4 OSINT/blockchain/AI-ML/hardware — DONE 16 Dec: hint/checklist module.
V5 Assisted/Learning, team board, timed mode, plugin SDK — DONE 16 Dec.
V6 Blind-test hardening — DONE 16 Dec (6.0.0): prose token extraction, repeating-XOR/Vigenere/hash solvers, archive carving, FP gating, VeToD fail-closed (no_proxy bypass closed).
V6.1 Confidence honesty + coverage — DONE 16 Dec (6.1.0): thin-margin solver keys downgrade to GUESS, prose gating, RSA common-modulus, ECB detector, PHP SQLi taint, DMS coordinates.
V6.2 Proxy security + docs sync — DONE 16 Dec (6.2.0): VeToD fetch actually proxies (hostport bug fixed), guarded redirects (internal/scheme/downgrade/out-of-scope refused), internal-host parsing in all IP encodings, DNS-rebinding/no_proxy/proxy-failure tests, blind set #3.
V6.3 Architectural confidence + blind-#3 families — DONE 16 Dec (6.3.0): central provenance scoring (only exact literals LIKELY; constructed/weak GUESS; templates suppressed; dedupe final gate), Morse/Caesar/chr-list/zlib-git/TXT-reassembly decoders, Wiener decrypt, padding-oracle hypothesis.
V7 Generalisation & Coverage Release — DONE 16 Dec (7.0.0): generic recursive container unwrapping in intake (zip/tar/gzip/zlib/bz2/xz nested any order, members re-fed through classify/plugin pipeline, depth/count/size/ratio bounded, traversal/symlink/hardlink-safe), fuzzy RSA key parsing (token scoring + value-shape disambiguation, no synonym enumeration), Morse wrap robustness, ROT47/affine/Brainfuck (bounded), XXE hypothesis, OSINT handle noise suppression, direct unit tests for parse_rsa/intake/forensics.
V8 Optional AI provider interface (user-supplied/free/local models), fully usable without it — FUTURE, not started.

## Testing
Fixture challenges per category with known flags + decoys; false-positive tests; sandbox escape/zip-slip tests; deterministic reports; CI matrix.

## Risks
Scope creep (MVP first), unsafe binaries (sandbox), false flags (confidence labels), tool absence (graceful degradation), laptop resources (caps/timeouts).

## Success
Solve easy/medium fixture set end-to-end, useful evidence on hard ones, zero unlabelled guesses, ₹0 running cost.

## Amendments (16 Dec review)
- CTFd integration in MVP: pull challenges/points/descriptions/attachments via /api/v1/challenges with user token; flag submission opt-in only, never automatic, only CONFIRMED candidates, show exact flag/challenge before submit.
- Crypto: detect optional RsaCtfTool for known RSA weaknesses; keep native encoding/XOR/Vigenere chain solver.
- Web traffic through VeToD proxy (domain scope, fail-closed, rate limit, evidence log) instead of new safety layer; note VeToD has no method/path/IP/port allowlists.
- Automatic decoder chaining: bounded depth 3–4 BFS/DFS over decode primitives, flag-regex + entropy/context check after every step, prune duplicates/size blowup, record full chain.
- Wordlists: detect rockyou.txt, fallback small built-in list, user wordlist path; feed steghide/john/hashcat with caps/timeouts.
- Plugin interface from V1: Protocol/ABC (detect, hypotheses, run, parse, report), even if only 2 plugins initially.
- Evidence hash-chain: each finding includes prev_hash + own SHA256 over canonical record; tamper-evident writeups.
- Tool adapters: per-tool version detection + parser adapters, golden-output tests per supported version; hypothesis engine consumes normalized findings only.

## Pre-code decisions (16 Dec)
- Plugin Protocol: detect(artifact)->bool, hypotheses(artifact)->list[Hypothesis], run(hypothesis)->RawResult, parse(raw)->Finding, report(finding)->str. First plugins: crypto/encoding, forensics/stego.
- Evidence hash-chain is per-challenge (genesis = challenge input hash), not global.
- CTFd submit: CLI confirmation + cooldown, one challenge per confirmation, autonomous mode cannot submit; rate-limit submissions, log response.
- Tool adapters first: exiftool, binwalk, steghide — pin detected versions in fixtures, golden-output tests before hypothesis-engine integration.

## Progress
- V1 MVP, V2–V5 shipped as 5.0.0, mascot CLI 5.1.x — 16 Dec 2026.
- Launched on GitHub (rithinkrishnakv/PwnPal) at 5.1.1, 16 Dec 2026.
- V6.0.0 blind-test hardening (blind #1: 4/12 -> 11/12 re-run), V6.1.0
  confidence honesty (fresh blind #2: 6/12 -> 8/12 re-run, 8/9
  flag-bearing + 3/3 ceiling, 0 LIKELY FP).
- V6.2.0 proxy security pass + blind set #3 (fresh constructions:
  3/9 flag-bearing solved, 2/3 ceiling, 1 LIKELY FP — see
  BLIND_TEST_3.md). 156 tests, ruff + mypy strict clean.
- V6.3.0 architectural confidence (blind #3 re-run 8/9 LIKELY + Morse
  exact GUESS, 3/3 ceiling, 0 FP).
- Blind set #4 (variant-heavy) at V6.3: 1/8 flag-bearing, 3/4 ceiling,
  0 LIKELY FP — precision held, recall broke on relabelling/nesting.
- V7.0.0 generalisation & coverage: blind #4 re-run 6/8 LIKELY + 2
  exact GUESS (constructed), 4/4 ceiling, 0 FP; blind #3 unchanged
  (8/9 + Morse GUESS, 3/3). 178 tests, ruff + mypy strict clean.
- Current version: 7.0.0 (pyproject / README badges are canonical).
