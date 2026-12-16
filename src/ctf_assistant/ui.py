"""PwnPal terminal UI — zero dependencies, pure ANSI.

Design language mirrors the logo: a hooded chess pawn holding a flag,
cyan (``>_`` prompt / flag outline) melting into purple (hood / base).
Everything degrades gracefully:

- ``NO_COLOR`` env, ``TERM=dumb``, ``--plain`` or ``--no-color`` -> no ANSI.
- Non-TTY stdout (pipes, CI, redirects) -> plain output, no banner/spinner,
  so scripts keep parsing exactly what they parsed before.
- ``--color always`` forces the pretty UI (used by tests / screenshots).
"""
from __future__ import annotations

import os
import shutil
import sys
import textwrap
import threading
import time
from types import TracebackType
from typing import ClassVar, Self, TextIO

from . import __version__

# ---------------------------------------------------------------- palette
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[96m"        # logo flag outline / >_ prompt
CYAN_DEEP = "\033[36m"
PURPLE = "\033[95m"      # logo hood highlights
PURPLE_DEEP = "\033[35m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
WHITE = "\033[97m"
GREY = "\033[90m"

CONFIDENCE_COLORS = {"CONFIRMED": GREEN, "LIKELY": CYAN, "GUESS": YELLOW}
CONFIDENCE_ICONS = {"CONFIRMED": "✔", "LIKELY": "◆", "GUESS": "?"}

# Hooded pawn + flag: half-block art generated offline from
# assets/pwnpal-logo-transparent.png (34x20 cells, palette-quantised).
# Each row is (top, bottom); a space is transparent, any other char's
# codepoint minus 0x100 indexes _PAWN_PALETTE (1-based). No image deps.
_PAWN_PALETTE: list[tuple[int, int, int]] = [(51, 204, 204), (102, 153, 153), (51, 153, 153), (204, 204, 204), (51, 102, 153), (102, 204, 204), (51, 153, 204), (51, 51, 51), (102, 255, 255), (51, 51, 102), (51, 102, 102), (51, 0, 51), (102, 102, 102), (102, 102, 153), (0, 0, 51), (0, 51, 51), (0, 153, 204), (153, 204, 204), (204, 255, 255), (255, 255, 255), (0, 51, 102), (51, 255, 204), (51, 51, 153), (0, 0, 0), (0, 102, 153), (153, 153, 153), (153, 153, 204), (102, 51, 153), (0, 153, 153), (102, 51, 102), (204, 204, 255), (0, 102, 102), (51, 0, 102), (51, 204, 255), (102, 0, 102), (51, 255, 255), (153, 102, 153), (0, 204, 204), (204, 51, 204), (153, 102, 204), (204, 51, 255), (153, 51, 204), (153, 51, 255), (153, 102, 255), (51, 51, 204), (102, 102, 204), (102, 153, 102), (102, 153, 255), (102, 51, 204), (204, 102, 255), (153, 51, 153), (204, 153, 255)]
_PAWN_ROWS: list[tuple[str, str]] = [
    ('                   āăā            ', '                  āĂĄąā           '),
    ('                  āąĈąĉ           ', '        Ćăąăćā     ćĈăćąąąăāĉ     '),
    ('       āċČĊċăăă    āĎĈďĈĈĈĈĊċąăăă ', '      ćĊĈĊčĊċĂăă   āĎĈĐĊĂąċĐĈČĈČċ '),
    ('     āċĈĊĊĊĊĊĊąĂă  āĎĊďĊĄēĔĒċĕĊČą ', '    āąĊĈĊĊĊĊĊăđăăă  ąĊĐĊĒēĔĔĔĄĊďă '),
    ('   ĖąĊĈĊĊĊčĎčĊăāāęăĉąĊĐĕĒĒĂĚĄěĐĐā ', '   ăėĈĊĈĊččĈĘĘĘĘęāĂāăċĐĐĒąďĐĐďĈďċĉ'),
    ('  āĜĊĈĈĊčĊďĘĈĈĈďĘĐăĝąċĐĐĒĂĕĊĈĈĈďċĉ', ' āĎĜĐďĈčĈĈčĈĐĈĈččĘĐăĊĎďċĒĒĂĐĐĐĐĐďć'),
    (' ăĜĈďĈċĈĊěĞĎĎčĚčĚčĘĕąċĐĐĐĕĕĈġġġĊąĆ', ' ćĞČĊĊĈĈğĄĈčĔĔĔĈĚĚĘĘęċďĠăāāćăąąā  '),
    (' ĢċĞĊĈĘěĔĔďĊĔĄĄĚĄčĘĐċċăĉ          ', ' ăĜĊĊĘĘěĔĔĔĔĔĚĄĔĄĘĘĠĠċā           '),
    (' ĎģĈďĘĘĈěğĔĔĔĔĔĒĈĘĕĂĂĈċĤ          ', ' ăģĈĘĘĘĘĘĈčĎĎčĊĘĘĕċĚĎĔĄă          '),
    (' āąġĈĈĈĐďĘĊĎĎĥĞĘĈċăĂčĚĔĂā         ', '  ĉăĊĊĈĊĊĊĈĎĄĔěĘĊċċĠĊĔĔĂā         '),
    ('   ĤėČĘďďĈĈĐĈĎčĐĈĐďĈĈčĎċă         ', '   āĊĊĊĈĐďĈďďĘĘĐďċĐĈďďĈĠā         '),
    ('   ąĜĊĊĈĐďĊďĕęĕĐďĊĐďĘĈĞċĉ         ', '  ćĜĊĊĈďĘĘĈĐĕĦĦĐĐĐďďďČĜā          '),
    ('  ąĞĊĊĈĊĊĈďĐĕĝęđęĐĐďĊċĞć          ', '  ĎĞĈďĈċĈĈĈĈĐĕĐĕĕĐĕăĢăĞă          '),
    ('  ăġďďĊĈĈĈĈĊĐĐĐĐĐĐĕă ăĊă          ', '  āąČďĈďďĘĈĈĐĐĐĐĐďĕă āĊą          '),
    ('   āċďĈďĘĐĈďďďďďďĕęă āąĎ          ', '    ĉăČďĘďĘĘĘĘďďĐĠċĉ ĤąĎā         '),
    ('     ĉąČĘĘďďďďĈĈĊĕă   ąĜā         ', '     ĤąĜďďďďďďďďĐĝă   ăĞā         '),
    ('    ĢąĜĜĈĈĈĈĐďďČĊăăăā āă          ', '   āąħĨĊĈĈĈĈďďďĈĈċĆĆăā            '),
    ('   ĂĩĨĊĊĊĊĊĊĊĈĈĈĊĊĈĤāă            ', '   čĪĜĊĊĊĊĊĊĊĊĈĈĐĊĐđĝă            '),
    (' ĬĮĞĜĊĈĈĈĈĈĈĈĈďďĐĐĕăāĠĢ           ', 'īĭĘĞĪĞĈĈČďďďďďďĐĈĊĊĝĝįğİ          '),
    ('īıĜġČČďďďďďďďďĘĘďČĈĞĥĴĲ           ', '   ĲĪĪĳĜĜĜĞĞĞĞĜĎĥĨĨĲ              '),
]


def _fg(rgb: tuple[int, int, int]) -> str:
    return f"\033[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def _bg(rgb: tuple[int, int, int]) -> str:
    return f"\033[48;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def color_enabled(stream: TextIO | None = None, *, plain: bool = False,
                  no_color: bool = False, color: str = "auto") -> bool:
    """Decide whether ANSI colour is welcome on ``stream``."""
    if plain or no_color or color == "never":
        return False
    if "NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb":
        return color == "always" and "NO_COLOR" not in os.environ
    if color == "always":
        return True
    out = stream if stream is not None else sys.stdout
    return bool(getattr(out, "isatty", lambda: False)())


def pretty_enabled(stream: TextIO | None = None, *, plain: bool = False,
                   json_mode: bool = False, color: str = "auto") -> bool:
    """Pretty cards/banner only for humans: TTY, or explicitly forced."""
    if plain or json_mode:
        return False
    if color == "always":
        return True
    out = stream if stream is not None else sys.stdout
    return bool(getattr(out, "isatty", lambda: False)())


class Style:
    """Tiny ANSI painter; every method is a no-op when disabled."""

    def __init__(self, enabled: bool = False, width: int | None = None) -> None:
        self.enabled = enabled
        cols = width or shutil.get_terminal_size((100, 24)).columns
        self.width = max(60, min(cols, 104))

    def paint(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        return "".join(codes) + text + RESET

    # semantic helpers -------------------------------------------------
    def title(self, text: str) -> str:
        return self.paint(text, BOLD, WHITE)

    def heading(self, text: str) -> str:
        return self.paint(f"▸ {text}", BOLD, CYAN)

    def accent(self, text: str) -> str:
        return self.paint(text, CYAN)

    def violet(self, text: str) -> str:
        return self.paint(text, PURPLE)

    def dim(self, text: str) -> str:
        return self.paint(text, DIM)

    def success(self, text: str) -> str:
        return self.paint(f"✔ {text}", GREEN)

    def warn(self, text: str) -> str:
        return self.paint(f"⚠ {text}", YELLOW)

    def error(self, text: str) -> str:
        return self.paint(f"✘ {text}", BOLD, RED)

    def badge(self, confidence: str) -> str:
        icon = CONFIDENCE_ICONS.get(confidence, "◆")
        return self.paint(f"{icon} {confidence}",
                          BOLD, CONFIDENCE_COLORS.get(confidence, CYAN))

    def bar(self, score: float, cells: int = 18) -> str:
        filled = max(0, min(cells, round(score * cells)))
        color = CYAN if score >= 0.8 else PURPLE if score >= 0.5 else GREY
        return (self.paint("█" * filled, color)
                + self.paint("░" * (cells - filled), GREY))

    # layout -----------------------------------------------------------
    def banner(self) -> str:
        wordmark = [
            self.paint("PwnPal", BOLD, WHITE)
            + self.dim(f"  v{__version__}"),
            self.paint("Universal CTF Assistant", CYAN),
            self.dim("your pawn, your pal"),
            self.dim("evidence-labelled flags"),
            "",
            self.paint("♟ crypto · forensics · web", PURPLE),
            self.paint("  RE/pwn · intel", PURPLE),
            self.dim("nothing is CONFIRMED"),
            self.dim("until a checker says so"),
        ]
        lines: list[str] = []
        for i, row in enumerate(_PAWN_ROWS):
            art = self._pawn_row(row, overlay=i == 11)
            right = wordmark[i - 3] if 0 <= i - 3 < len(wordmark) else ""
            lines.append(f"  {art}  {right}".rstrip())
        return "\n".join(lines)

    def _pawn_row(self, row: tuple[str, str], *, overlay: bool = False) -> str:
        top, bottom = row
        out: list[str] = []
        for col, (t, b) in enumerate(zip(top, bottom, strict=True)):
            if overlay and col == 15:  # >_ on the hoodie, as in logo
                out.append(self.paint(">_", BOLD, CYAN))
                continue
            if overlay and col == 16:
                continue
            ti = 0 if t == " " else ord(t) - 0x100
            bi = 0 if b == " " else ord(b) - 0x100
            if not self.enabled:
                out.append("█" if ti and bi else "▀" if ti
                           else "▄" if bi else " ")
            elif ti and bi:
                out.append(_fg(_PAWN_PALETTE[ti - 1])
                           + _bg(_PAWN_PALETTE[bi - 1]) + "▀" + RESET)
            elif ti:
                out.append(_fg(_PAWN_PALETTE[ti - 1]) + "▀" + RESET)
            elif bi:
                out.append(_fg(_PAWN_PALETTE[bi - 1]) + "▄" + RESET)
            else:
                out.append(" ")
        return "".join(out).rstrip()

    def card(self, title: str, body: list[str], *, accent: str = CYAN) -> str:
        inner = self.width - 4
        head = f" {title} "
        top = "╭─" + head + "─" * max(0, self.width - 3 - len(head)) + "╮"
        lines = [self.paint(top, accent)]
        for raw in body:
            for piece in raw.splitlines() or [""]:
                for wrapped in self._wrap(piece, inner):
                    pad = inner - _visible_len(wrapped)
                    lines.append(self.paint("│ ", accent) + wrapped
                                 + " " * max(0, pad)
                                 + self.paint(" │", accent))
        lines.append(self.paint("╰" + "─" * (self.width - 2) + "╯", accent))
        return "\n".join(lines)

    def table(self, headers: list[str], rows: list[list[str]]) -> str:
        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], _visible_len(cell))
        # shrink the widest column until the table fits the terminal
        while sum(widths) + 3 * len(widths) + 1 > self.width and max(widths) > 12:
            widths[widths.index(max(widths))] -= 1

        def fmt(cells: list[str], header: bool = False) -> str:
            parts = []
            for i, cell in enumerate(cells):
                text = _truncate(cell, widths[i])
                pad = widths[i] - _visible_len(text)
                if header:
                    text = self.paint(text, BOLD, CYAN)
                parts.append(text + " " * pad)
            return "  ".join(parts).rstrip()

        rule = self.paint("─" * min(self.width,
                                     sum(widths) + 3 * len(widths) - 2), GREY)
        return "\n".join([fmt(headers, header=True), rule,
                          *[fmt(r) for r in rows]])

    def _wrap(self, raw: str, width: int) -> list[str]:
        if not raw:
            return [""]
        if _visible_len(raw) <= width:
            return [raw]
        # wrap on visible text; ANSI codes ride along inside words
        return textwrap.wrap(raw, width=width, replace_whitespace=False,
                             drop_whitespace=True) or [raw[:width]]


def _visible_len(text: str) -> int:
    length, i = 0, 0
    while i < len(text):
        if text[i] == "\033":
            end = text.find("m", i)
            i = len(text) if end == -1 else end + 1
        else:
            length += 1
            i += 1
    return length


def _truncate(text: str, width: int) -> str:
    if _visible_len(text) <= width:
        return text
    out, shown, i = [], 0, 0
    while i < len(text) and shown < width - 1:
        if text[i] == "\033":
            end = text.find("m", i)
            end = len(text) if end == -1 else end + 1
            out.append(text[i:end])
            i = end
        else:
            out.append(text[i])
            shown += 1
            i += 1
    return "".join(out) + "…" + (RESET if "\033" in text else "")


class Spinner:
    """Pawn-flag spinner on stderr; silent unless stderr is a real TTY.

    Safe by construction: no-op when disabled, daemon thread, always
    clears its line, never writes to stdout (JSON stays pure).
    """

    FRAMES: ClassVar[list[str]] = ["♟⚑", "♟ ⚑", "♟  ⚑", "♟ ⚑"]

    def __init__(self, label: str = "investigating", *, enabled: bool = False,
                 stream: TextIO | None = None) -> None:
        self.label = label
        self.stream = stream if stream is not None else sys.stderr
        self.enabled = enabled and bool(
            getattr(self.stream, "isatty", lambda: False)())
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self) -> Self:
        if self.enabled:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, exc_type: type[BaseException] | None,
                 exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
            self.stream.write("\r\033[K")
            self.stream.flush()

    def _spin(self) -> None:
        i = 0
        while not self._stop.is_set():
            frame = self.FRAMES[i % len(self.FRAMES)]
            self.stream.write(f"\r{CYAN}{frame}{RESET} {self.label}…")
            self.stream.flush()
            i += 1
            time.sleep(0.18)
