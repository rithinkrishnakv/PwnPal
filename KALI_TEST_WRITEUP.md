# PwnPal Kali Test Writeup — 16 Dec 2026

Environment: Rithin's Kali, Python 3.14.7. Tools detected live: exiftool 13.55, binwalk, steghide 0.6.0, tshark, ghidra, radare2, john, hashcat, rockyou.txt.
Test suite on Kali: **15 passed**.

## Challenges run (all types PwnPal supports)
| Type | Input | Result |
|---|---|---|
| Crypto/encoding | base64(base32(reverse(flag))) | `FLAG{multilayer_works}` via base64 -> base32 -> reverse ✅ |
| Forensics | ZIP with note | `FLAG{zip_evidence}` ✅ |
| Web | HTML comment + form | `FLAG{web_comment}`, web classification 0.9 ✅ |
| RE/Pwn | ELF binary (static only, never run) | ELF x86-64 triage, exiftool+binwalk live ✅ |
| Blockchain | Solidity tx.origin/call | tx.origin hypothesis + checklist ✅ |
| OSINT | URL/handle/coordinates | coordinates extracted, public-source note ✅ |
| AI/ML | pickle/model text | pickle-never-load warning ✅ |
| Hardware/IoT | UART/SPI/I2C/JTAG text | intel classification 0.8 ✅ |

## Honest issues found
- Duplicate flag candidates in report (same flag 2-3x from different plugins) — needs dedupe.
- ROT13 false variant `SYNT{...}` still emitted beside real flag — prune harder.
- binwalk version detection broken (`--version` treated as file) — adapter bug, results still parse.
- Classification over-weights crypto (0.8) on plain text files.

Verdict: core solving works live on Kali across all supported types; polish bugs above are V6 fixes.

## Fixes — 5.0.1 (16 Dec 2026)
All four issues fixed with regression tests (`tests/test_regressions.py`):
dedupe across plugins (best confidence/shortest chain, reported once);
ROT13/reverse variants pruned when a cleaner flag exists (lone ROT13 flag
kept); binwalk version parsed from `--help` banner with `unknown` fallback;
crypto classification needs an encoded/crypto signal, intel signals widened.
Verified on the dev VM (pytest/ruff/mypy); Kali retest pending.
