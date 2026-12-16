from __future__ import annotations

import os
from pathlib import Path

BUILTIN = ["password", "letmein", "admin", "ctf", "flag", "secret", "hidden",
           "stego", "challenge", "hunter2", "123456", "qwerty"]
ROCKYOU_PATHS = ["/usr/share/wordlists/rockyou.txt",
                 "/usr/share/wordlists/rockyou.txt.gz",
                 str(Path.home() / "rockyou.txt")]


def find_wordlist(explicit: str | None = None) -> tuple[Path | None, list[str]]:
    """Return (path, words). Path set when a real wordlist file is used."""
    candidates = [explicit, os.environ.get("CTF_WORDLIST"), *ROCKYOU_PATHS]
    for cand in candidates:
        if cand and Path(cand).is_file() and not cand.endswith(".gz"):
            return Path(cand), []
    return None, list(BUILTIN)


def iter_words(explicit: str | None = None, cap: int = 100_000) -> list[str]:
    path, builtin = find_wordlist(explicit)
    if path is None:
        return builtin[:cap]
    words: list[str] = []
    with path.open(errors="ignore") as fh:
        for line in fh:
            words.append(line.rstrip("\n"))
            if len(words) >= cap:
                break
    return words
