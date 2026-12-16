# Changelog

## 7.0.0 — generalisation & coverage release (16 Dec 2026)
Blind set #4 was deliberately variant-heavy and scored 1/8
flag-bearing at V6.3 with 0 LIKELY false positives: precision held,
recall broke on surface relabelling and container nesting. V7 closes
those as classes, not instances:
- **Generic recursive container unwrapping** (`intake.unwrap_containers`):
  zip/tar/tar.gz/gzip/zlib/bz2/xz/lzma nested in any order, appended
  archives carved at offset, every member re-fed through the same
  classify/plugin pipeline as the root artifact (engine), and container
  nodes unwrapped inside the decoder chain (base64-of-tar.gz works).
  Bounded by depth (6), member count (200), per-member (20MB) and
  total (64MB) caps plus a 100x expansion-ratio bomb guard;
  traversal/absolute/symlink/hardlink/device entries refused; identical
  member bytes returned once. Nothing touches disk.
- **Fuzzy RSA parsing**: keys scored by tokens (modulus/mod/n,
  exponent/exp/e, ciphertext/cipher/enc/c) and disambiguated by value
  shape (n largest and >=64 bits on the fuzzy path, e small/odd, c
  large and below n), exponent/ciphertext paired by suffix
  (a/b, 1/2, first/second) or order. No synonym enumeration to fall
  behind the next author's naming convention; `mode`/`expected`/
  `encoding` do not score. Common-modulus/small-e/Wiener unchanged,
  still verified by re-encryption.
- **Morse trigger robustness**: unicode dots/dashes, / | multi-space
  word separators, runs embedded in prose, and wrap instructions in
  any wording ("joined by underscores, lowercase, as FLAG{...}") —
  assembled flag stays constructed GUESS, and wrap construction never
  fires on ROT13/reverse-transformed instruction text.
- **ROT47, affine, Brainfuck**: ROT47 gated on hint/flag-literal;
  affine 12x26 brute force on flag-shaped tokens (template tokens
  refused — brute force over FLAG{lat,lon} manufactured known-prefix
  false flags; affine/ROT47 ciphertext twins pruned centrally);
  Brainfuck bounded interpreter (1M steps, 10k output, tape bounds,
  no input).
- **XXE hypothesis** in web audit (LIBXML_NOENT/DTDLOAD,
  simplexml_load_* without NONET, XMLReader substitution, lxml
  resolve_entities, DocumentBuilderFactory without
  disallow-doctype, external ENTITY); safe configs noted, not flagged.
- **OSINT handle noise**: @ glued inside encoded tokens (ROT47
  ciphertext) is no longer a handle; real handles need a word boundary.
- **Blind set #4 re-run**: 6/8 flag-bearing solved at LIKELY, 2 exact
  at GUESS (constructed DMS/Morse, by design), 4/4 partial-ceiling,
  **0 false positives, 0 wrong LIKELY** (was 1/8, 3/4, 1 FP).
  Blind #3 regression unchanged: 8/9 LIKELY + Morse exact GUESS,
  3/3 ceiling, 0 FP. Re-runs are regression evidence on
  tuned-against sets, not fresh blind scores.
- **Tests 156 -> 178**, incl. direct unit tests for `parse_rsa`,
  intake unwrapping (nesting order, stream formats, carving,
  traversal/symlink/hardlink refusal, bomb/depth/count caps) and
  forensics helpers — the thin modules the coverage audit flagged.
  Ruff + mypy strict clean; VeToD proxy suite passes unchanged.

## 6.3.0 — architectural confidence + blind-#3 families (16 Dec 2026)
- **Central flag-engine scoring.** Every candidate declares provenance
  (`literal` / `constructed` / `weak-solve` on `FlagCandidate.origin`)
  and `flags.score_flag`/`make_flag` is the only place confidence is
  decided; decoders/plugins no longer score their own output. Only an
  exact observed/decoded literal may be LIKELY. Template/wrap
  placeholders (`FLAG{WORD1WORD2}`, `part1part2`, `your_flag_here`, ...)
  are suppressed entirely; flags constructed from parts (Morse wrap,
  format template + cracked password / coordinates) and thin-margin
  solver output are GUESS. `dedupe_candidates` re-scores every
  candidate as a final gate, and engine evidence-promotion cannot
  re-emit a reported constructed flag as an observed literal — the
  Morse wrong-LIKELY failure mode is closed architecturally, not per
  decoder. Note: hash-crack/coordinate constructions that were LIKELY
  in V6.0-V6.2 are now GUESS by design.
- **New decoder families**: Morse (with wrap-construction at GUESS),
  Caesar brute-force over prose (thin margin = weak-solve GUESS,
  Caesar-template twins pruned), chr()/code-point lists, bare
  zlib/gzip + git-object header stripping, base64/hex split across
  DNS TXT records rejoined in order.
- **RSA Wiener now decrypts**: recovered (or given) d is applied to c
  and verified by re-encryption before the plaintext is reported;
  small-e root plaintext is decoded too.
- **Padding-oracle hypothesis** for CBC + padding-validity leak text;
  hex labelled `iv=`/`ciphertext=` is no longer hash-identified or
  hash-cracked. Classification nits: `uart` word-boundary (no longer
  fires on "Quarterly"), delegatecall raises intel, SQLite/zlib typing.
- **Blind set #3 re-run**: 8/9 flag-bearing solved at LIKELY, Morse
  flag recovered exactly at GUESS (constructed), 3/3 partial-ceiling
  hypotheses, 0 false positives (was 3/9, 2/3, 1 LIKELY FP).
  Regression evidence on the tuned-against set. Blind #1/#2 artifacts
  no longer exist on disk; their cases live in the test suite.
- **Tests 141 -> 156**, ruff + mypy strict clean.

## 6.2.0 — VeToD proxy security + blind set #3 (16 Dec 2026)
- **VeToD fetch actually proxies now.** The always-proxy handler passed
  the full proxy URL to `set_proxy()` (which wants host:port), so
  urllib tried to resolve `http://host:port` as a DNS name and every
  proxied fetch failed — the dead-proxy test passed for the wrong
  reason. Fixed; a fake-proxy test now proves absolute-URI requests
  reach the proxy and the target sees zero direct hits.
- **Guarded redirects**: only http(s), no embedded credentials, no
  https->http downgrade, redirect host must stay in `--scope-host`
  scope when set, and redirects to internal hosts are refused unless
  the initial URL was that same internal host. Redirect loop capped.
- **Internal-host parsing, not blocklists**: loopback/private/
  link-local/reserved detection across dotted, octal, hex, short and
  single-integer IPv4 forms, IPv6 incl. v4-mapped, and localhost names.
- **No fallback surface**: opener is built with an explicit handler
  set (no FTP/file/data handlers for a redirect to land on), invalid
  proxy URLs refused without echoing credentials, target URLs with
  embedded credentials / whitespace / bad ports refused, probe paths
  reject `//host`, backslash and control characters, scope comparison
  is case/trailing-dot normalised.
- **Tests 69 -> 141**: fake-proxy suite covering internal targets in
  every IP encoding, no_proxy variants, DNS-rebinding simulation
  (target name never resolved locally), redirect escapes, proxy
  403/dead/invalid, and probe scope hardening.
- **Blind set #3** (fresh constructions, no tuning): 3/9 flag-bearing
  solved, 2/3 partial-ceiling, 1 LIKELY FP (template placeholder).
  See BLIND_TEST_3.md; ranked fixes recorded, none applied this pass.
- **PLAN.md synced** to shipped reality (V6/V6.1/V6.2 done, V7 future
  optional AI; stdlib-only stack as built).

## 6.1.0 — confidence honesty + coverage (16 Dec 2026)
- **Thin-margin solver keys downgrade to GUESS.** Repeating-XOR columns
  won by <0.30 log-likelihood/byte (or <8 bytes) and Vigenere columns
  with thin chi-squared margins / brute-forced shifts with thin score
  margins mark the solve weak; flags from weak solves are GUESS, never
  LIKELY. Fixes the fresh-blind wrong-LIKELY near-miss flag. Crib solves
  are exact and exempt. Solver tuples now return a `weak` flag.
- **Prose gating for solvers.** XOR/Vigenere no longer run on ordinary
  sentences (or prose children manufactured by rot13/reverse/base85);
  ciphertext-shaped nodes (decoded blobs, bare tokens, flag-shaped
  tokens) still solve. Template flags (FLAG{password}) no longer
  trigger a Vigenere solve of the surrounding prose. Identity-ish
  XOR "solves" (mostly-zero key) rejected.
- **RSA common modulus**: parse n/e1/c1/e2/c2 (incl. tuple shape),
  Bezout solve with modular inverses, verified by re-encryption
  before any flag is emitted.
- **AES-ECB detector**: repeated 16-byte blocks in hex/base64
  ciphertext reported as an ECB hypothesis (padding blocks ignored).
- **PHP SQLi**: superglobal -> variable -> SQL interpolation/
  concatenation taint into mysqli_query/query sinks; prepared
  statements not flagged. PHP signals raise web classification.
- **DMS coordinates**: 10°31'12.0"N 76°13'48.0"E (unicode primes,
  decimal-minutes, S/W) parsed, converted, and constructed into
  FLAG{lat,lon} templates at the stated precision. Code decorators
  (@app.route) no longer extracted as OSINT handles.
- Fresh blind set re-run: 6/12 -> **8/12 solved** (8/9 flag-bearing,
  3/3 partial-ceiling correct hypotheses, 1 GUESS FP, **0 LIKELY FP**);
  regression set unchanged 11/12 + 1 ceiling. Tests 52 -> 69,
  ruff + mypy strict clean.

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
