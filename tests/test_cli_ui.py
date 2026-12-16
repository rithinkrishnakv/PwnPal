from __future__ import annotations

import json

import pytest

from ctf_assistant.cli import main
from ctf_assistant.ui import Spinner, Style, _visible_len, color_enabled, pretty_enabled

ENCODED = "RkxBR3tkZW1vfQ=="  # FLAG{demo}
ANSI = "\033["


def _analyze(tmp_path, *extra):
    return ["analyze", ENCODED, "--challenge", "Demo", "--points", "100",
            "--db", str(tmp_path / "ev.db"), *extra]


def test_plain_is_classic_markdown_no_ansi(tmp_path, capsys):
    assert main(_analyze(tmp_path, "--plain")) == 0
    out = capsys.readouterr().out
    assert ANSI not in out and "PwnPal" not in out
    assert "# Demo (100 pts)" in out
    assert "FLAG{demo}" in out


def test_global_plain_before_subcommand(tmp_path, capsys):
    assert main(["--plain", *_analyze(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert ANSI not in out and "# Demo (100 pts)" in out


def test_non_tty_defaults_to_plain(tmp_path, capsys):
    assert main(_analyze(tmp_path)) == 0
    out = capsys.readouterr().out
    assert ANSI not in out and "╭" not in out


def test_json_is_pure_and_structured(tmp_path, capsys):
    assert main(_analyze(tmp_path, "--json")) == 0
    out = capsys.readouterr().out
    assert ANSI not in out
    payload = json.loads(out)
    assert payload["tool"] == "pwnpal"
    assert payload["challenge"] == "Demo"
    assert payload["classification"]["crypto"] == 0.8
    assert payload["flags"][0]["value"] == "FLAG{demo}"
    assert payload["flags"][0]["confidence"] == "LIKELY"
    assert payload["findings"]


def test_color_always_pretty_banner_cards_tables(tmp_path, capsys):
    assert main(_analyze(tmp_path, "--color", "always")) == 0
    out = capsys.readouterr().out
    assert ANSI in out
    assert "PwnPal" in out and "▀" in out and ">_" in out
    assert "Classification" in out and "█" in out
    assert "Flag candidates" in out and "FLAG{demo}" in out
    assert "╭" in out and "Findings" in out and "Next steps" in out


def test_no_color_flag_and_env(monkeypatch, tmp_path, capsys):
    assert main(_analyze(tmp_path, "--color", "always",
                         "--no-color")) == 0
    assert ANSI not in capsys.readouterr().out
    monkeypatch.setenv("NO_COLOR", "1")
    assert color_enabled(color="always") is False
    assert main(_analyze(tmp_path, "--color", "always")) == 0
    assert ANSI not in capsys.readouterr().out


def test_pretty_decision_matrix(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert pretty_enabled(plain=True, color="always") is False
    assert pretty_enabled(json_mode=True, color="always") is False
    assert pretty_enabled(color="always") is True


def test_help_has_examples(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "examples:" in out
    assert "pwnpal analyze" in out and "--json" in out
    assert "NO_COLOR" in out


def test_friendly_arg_error(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["analyze", "--bogus"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "♟" in err and "pwnpal --help" in err
    assert "Traceback" not in err


def test_friendly_runtime_error(tmp_path, capsys):
    board = tmp_path / "board.json"
    args = ["board", "add", "--file", str(board), "--name", "A"]
    assert main(args) == 0
    capsys.readouterr()
    assert main(args) == 1  # duplicate challenge
    err = capsys.readouterr().err
    assert "duplicate challenge" in err and "Traceback" not in err


def test_board_tools_learn_json_and_plain(tmp_path, capsys):
    board = tmp_path / "board.json"
    assert main(["board", "add", "--file", str(board), "--name", "Warmup",
                 "--points", "100", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["challenges"][0]["name"] == "Warmup"
    assert main(["board", "list", "--file", str(board), "--plain"]) == 0
    assert "Warmup" in capsys.readouterr().out
    assert main(["tools", "--json"]) == 0
    assert set(json.loads(capsys.readouterr().out)["tools"]) == {
        "exiftool", "binwalk", "steghide"}
    assert main(["learn", "web", "--plain"]) == 0
    assert "Map routes" in capsys.readouterr().out


def test_style_card_table_bar_badge():
    style = Style(True, width=72)
    card = style.card("♟ Demo", ["hello " * 30])
    assert "╭" in card and "╰" in card
    table = style.table(["a", "b"], [["x" * 90, "y"]])
    assert "…" in table
    assert "█" in style.bar(0.8)
    assert "LIKELY" in style.badge("LIKELY")


def test_spinner_noop_when_disabled(capsys):
    with Spinner("working", enabled=False):
        pass
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_banner_is_halfblock_mascot_within_80_cols():
    banner = Style(True).banner()
    lines = banner.splitlines()
    assert len(lines) == 20
    assert max(_visible_len(line) for line in lines) <= 80
    assert "38;2;" in banner and "48;2;" in banner  # truecolor half-blocks
    assert ">_" in banner
    mono = Style(False).banner()  # --no-color: silhouette, no ANSI
    assert ANSI not in mono and "█" in mono and ">_" in mono
