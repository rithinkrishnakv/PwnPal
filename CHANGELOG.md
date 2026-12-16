# Changelog

## 6.0.0 — blind-test hardening (16 Dec 2026)
- Blind test 4/12 -> 11/12 solved on re-run (1 partial: Solidity
  reentrancy hypothesis, no flag literal to find), LIKELY false
  positives 9 -> 0. See BLIND_TEST.md.
- Prose token extraction: base64/hex/JWT tokens inside sentences are
  seeded into the decoder chain. Hex->XOR chaining fixed (printable
  XOR ciphertext was gated out). Repeating-key XOR (IC key-length +
  column solve + FLAG{ crib) and bounded Vigenere solve (IC + column
  Caesar + crib + brute-forced unknown shifts) added.
- Hash ID + bounded wordlist cracking for md5/sha1/sha256 in prose
  ($CTF_WORDLIST -> rockyou -> expanded built-in); flag constructed
  only when the challenge states the format template.
- Precision: template placeholders (FLAG{password}, FLAG{lat,lon})
  and code syntax (call{value:a}) suppressed incl. ROT13 twins;
  unknown-prefix candidates downgraded to GUESS; decoy transforms
  pruned; decoder gated on binaries (direct flags + string tokens
  only); candidates capped at 20, LIKELY first.
- Appended ZIP/gzip carving in memory with entry/size caps and
  traversal/symlink refusal; JWT-claim and evidence flags promoted
  to candidates; OSINT coordinate template construction; JWT/coords
  classification signals.
- VeToD fail-closed hardened: stock urllib honours no_proxy, which
  silently bypassed the proxy for localhost targets — custom
  always-proxy handler + proxy URL validation, no direct fallback.
- Test depth: 34 -> 52 tests (RE ELF/PE variants, web-audit FP
  fixtures, VeToD unreachable-proxy/no-direct-fallback with a live
  local server, carving safety, solvers). ruff + mypy strict clean.

## 5.1.1 — logo-accurate banner (16 Dec 2026)
- Banner mascot is now half-block (▀/▄) art generated offline from
  `assets/pwnpal-logo-transparent.png`: hooded pawn, flag with ball top,
  white face, `>_` hoodie, cyan/purple truecolor, 34x20 cells, fits 80
  cols. Embedded as palette-encoded text — still zero runtime deps.
- `--no-color` renders the same mascot as a monochrome block silhouette;
  `--plain`/`--json`/`--no-banner` unchanged.

## 5.1.0 — CLI redesign (16 Dec 2026)
- Attractive zero-dependency terminal UI matching the pawn/flag logo:
  ASCII hooded-pawn banner (cyan→purple), coloured headings, cards for
  challenge/findings, tables with signal bars for classification, flag
  candidates and board/tools/CTFd, pawn spinner on stderr (TTY only).
- `--plain` (classic Markdown), `--json` (pure structured output) and
  `--no-color`/`--color auto|always|never` on every command, before or
  after the subcommand; `NO_COLOR` and non-TTY pipes always stay plain.
- Help ends with examples; argument/runtime errors are friendly one-liners
  (`PWNPAL_DEBUG=1` for tracebacks). No-command run shows banner + help.

## 5.0.1 — Kali-test fixes (16 Dec 2026)
- Flag candidates deduped across plugins (best confidence, shortest chain
  wins; reported once). ROT13/reverse false variants (e.g. `SYNT{...}` beside
  the real `FLAG{...}`) pruned when a cleaner flag exists; a lone
  ROT13-decoded flag is still kept.
- binwalk version detection fixed: parses the `--help`/`-h` banner
  ("Binwalk vX.Y.Z"), rejects error output, falls back to `unknown`.
- Classification: plain text no longer scores crypto=0.8 — crypto needs an
  encoded/crypto signal (base64/hex/base32 token, JWT, crypto keywords);
  Solidity/OSINT/hardware/AI signals now raise intel.

## 5.0.0 — V2–V5 (16 Dec 2026)
- V2 Web: offline source/header audit (comments, JS endpoints, forms, SQL/SSTI/IDOR
  hypotheses, hardcoded-secret signals, JWT decode-only, cookie flags);
  `pwnpal probe` GET-only via VeToD, exact scope-host allowlist, rate-limited
  (≥0.2s interval, ≤20 paths), no destructive requests.
- V3 RE/Pwn: pure-Python ELF/PE static triage (arch, PIE/NX/RELRO/ASLR/CFG,
  sections, strings, suspicious APIs, canary), tool detection, pwntools scaffold.
  Binaries are never executed.
- V4 Intel: OSINT public-artifact extraction + checklist (no facial
  recognition/doxxing), blockchain address formats + Solidity audit patterns,
  AI/ML signals (pickle never loaded), hardware/IoT + media hints.
- V5: assisted/learning/autonomous modes, team board JSON (status/owner/score,
  timed-CTF clock, handoff), plugin SDK (discovery via `pwnpal.plugins`
  entry points, validation, scaffold generator).
- Evidence labels + per-challenge hash-chain preserved across all plugins.

## 0.1.0 — V1 MVP
Crypto/encoding decoder chains, forensics/stego, tool adapters, wordlists,
CTFd pull + guarded submit, VeToD web fetch, evidence hash-chain.
