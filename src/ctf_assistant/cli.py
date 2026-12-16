from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, NoReturn

from . import __version__
from .adapters import tool_info
from .board import Challenge, TeamBoard
from .ctfd import CTFdClient
from .engine import analyze, classify
from .evidence import EvidenceStore
from .intake import identify, load_artifact, safe_extract_zip
from .models import Artifact, Finding
from .plugins.web import RateLimiter, probe_paths
from .sdk import assisted_next_steps, learning_note, scaffold_plugin
from .ui import PURPLE, Spinner, Style, color_enabled, pretty_enabled
from .vetod import CAVEAT, VeToDConfig
from .wordlist import find_wordlist

EXAMPLES = """\
examples:
  pwnpal analyze 'RkxBR3tkZW1vfQ==' --challenge Demo --points 100
  pwnpal analyze challenge.zip --extract-dir ./work --out report.md
  pwnpal analyze chal.elf --mode learning
  pwnpal analyze 'aGVsbG8=' --json          # machine-readable, no banner
  pwnpal analyze 'aGVsbG8=' --plain         # classic Markdown report
  pwnpal tools                              # exiftool/binwalk/steghide
  pwnpal board add --name Warmup --points 100 --category crypto
  pwnpal board list
  pwnpal learn web
  NO_COLOR=1 pwnpal analyze note.txt        # colour off, always honoured
"""


class PwnPalParser(argparse.ArgumentParser):
    """argparse, but errors sound like a pal, not a traceback."""

    def error(self, message: str) -> NoReturn:
        style = Style(color_enabled(sys.stderr))
        self.print_usage(sys.stderr)
        print(style.error(f"♟ {message}"), file=sys.stderr)
        print(style.dim("  try: pwnpal --help   (examples at the bottom)"),
              file=sys.stderr)
        raise SystemExit(2)


def _display_args(parser: argparse.ArgumentParser,
                  suppress: bool = False) -> None:
    # Subcommand copies use SUPPRESS defaults so a global flag given before
    # the subcommand (``pwnpal --plain analyze ...``) is not overwritten.
    default: Any = argparse.SUPPRESS if suppress else None
    group = parser.add_argument_group("display")
    group.add_argument("--plain", action="store_true", default=default,
                       help="classic plain output (no banner/cards/colour)")
    group.add_argument("--json", action="store_true", default=default,
                       help="machine-readable JSON only (analyze/board/tools)")
    group.add_argument("--no-color", action="store_true", default=default,
                       help="disable ANSI colour (NO_COLOR env also works)")
    group.add_argument("--color", choices=["auto", "always", "never"],
                       default=default,
                       help="colour policy (default: auto/TTY)")


def build_parser() -> argparse.ArgumentParser:
    parser = PwnPalParser(
        prog="pwnpal",
        description="♟⚑ PwnPal — Universal CTF Assistant. "
                    "Evidence-labelled findings; nothing is CONFIRMED "
                    "until a checker/CTFd accepts it.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version=f"pwnpal {__version__}")
    _display_args(parser)
    sub = parser.add_subparsers(dest="cmd")

    p = sub.add_parser("analyze", help="analyze text, file, ZIP, or (via VeToD) URL")
    p.add_argument("input", help="inline text, path to a file/ZIP, or URL")
    p.add_argument("--challenge", default="challenge")
    p.add_argument("--points", type=int)
    p.add_argument("--prefix", action="append", default=[], help="known flag prefix")
    p.add_argument("--out", help="write Markdown report here")
    p.add_argument("--db", default=".ctf-evidence.db")
    p.add_argument("--extract-dir", help="safely extract ZIP input here first")
    p.add_argument("--mode", choices=["autonomous", "assisted", "learning"],
                   default="assisted")
    p.add_argument("--no-banner", action="store_true",
                   help="pretty output without the pawn banner")
    _display_args(p, suppress=True)

    p = sub.add_parser("probe", help="GET-only web probes via VeToD, exact scope host")
    p.add_argument("base_url")
    p.add_argument("--scope-host", action="append", required=True)
    p.add_argument("--path", action="append", default=["/robots.txt"])
    p.add_argument("--interval", type=float, default=1.0,
                   help="seconds between requests (>=0.2)")
    _display_args(p, suppress=True)

    p = sub.add_parser("board", help="team board: add/update/list/handoff/timer")
    p.add_argument("action", choices=["add", "update", "list", "handoff", "timer"])
    p.add_argument("--file", default=".pwnpal-board.json")
    p.add_argument("--name", default="")
    p.add_argument("--points", type=int, default=0)
    p.add_argument("--category", default="misc")
    p.add_argument("--status", default="unsolved")
    p.add_argument("--owner", default="")
    p.add_argument("--flag", default="")
    p.add_argument("--notes", default="")
    p.add_argument("--hours", type=float, default=0)
    _display_args(p, suppress=True)

    p = sub.add_parser("learn", help="learning note for a category")
    p.add_argument("category")
    _display_args(p, suppress=True)

    p = sub.add_parser("scaffold-plugin", help="print plugin SDK scaffold")
    p.add_argument("name")
    _display_args(p, suppress=True)

    p = sub.add_parser("tools", help="show optional tool adapters")
    _display_args(p, suppress=True)

    p = sub.add_parser("wordlist", help="show wordlist source")
    p.add_argument("--wordlist")
    _display_args(p, suppress=True)

    p = sub.add_parser("ctfd-pull", help="pull challenges from CTFd (CTFD_TOKEN env)")
    p.add_argument("base_url")
    p.add_argument("--out", default="challenges.json")
    _display_args(p, suppress=True)

    p = sub.add_parser("ctfd-submit",
                       help="submit one verified flag (confirmation+cooldown)")
    p.add_argument("base_url")
    p.add_argument("challenge_id", type=int)
    p.add_argument("flag")
    p.add_argument("--i-verified", action="store_true",
                   help="you verified this flag; still requires typing SUBMIT")
    _display_args(p, suppress=True)

    p = sub.add_parser("verify-evidence", help="verify the evidence hash-chain")
    p.add_argument("challenge")
    p.add_argument("genesis_hash")
    p.add_argument("--db", default=".ctf-evidence.db")
    _display_args(p, suppress=True)
    return parser


class Display:
    """Resolved display mode for one invocation."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.plain = bool(getattr(args, "plain", None))
        self.json = bool(getattr(args, "json", None))
        self.color = getattr(args, "color", None) or "auto"
        self.no_color = bool(getattr(args, "no_color", None))
        self.pretty = pretty_enabled(plain=self.plain, json_mode=self.json,
                                     color=self.color)
        self.style = Style(self.pretty and color_enabled(
            plain=self.plain, no_color=self.no_color, color=self.color))

    def banner(self) -> None:
        if self.pretty:
            print(self.style.banner())
            print()


# --------------------------------------------------------------- analyze
def _render_analyze(style: Style, artifact: Artifact, challenge: str,
                    points: int | None, mode: str,
                    findings: list[Finding]) -> str:
    scores = classify(artifact)
    title = challenge + (f"  ·  {points} pts" if points else "")
    out: list[str] = [style.card(f"♟ {title}", [
        (f"{style.accent('artifact')}  {artifact.name}  "
         f"({identify(artifact.content)}, mode={mode})"),
        f"{style.accent('sha256')}    {style.dim(artifact.sha256)}",
    ]), "", style.heading("Classification")]
    rows = [[name, style.bar(score), f"{score:.2f}"]
            for name, score in sorted(scores.items(), key=lambda kv: -kv[1])]
    out.append(style.table(["category", "signal", "score"], rows))

    flags = [f for finding in findings for f in finding.flags]
    out += ["", style.heading("Flag candidates")]
    if flags:
        out.append(style.table(
            ["confidence", "flag", "via"],
            [[style.badge(f.confidence.value), style.title(f.value),
              " → ".join(f.chain) or "direct"] for f in flags]))
        out.append(style.dim("  nothing is CONFIRMED until a checker/CTFd "
                             "accepts it; GUESS is never submitted."))
    else:
        out.append(style.dim("  none yet — keep digging, pal."))

    out += ["", style.heading(f"Findings ({len(findings)})")]
    for finding in findings:
        body = [finding.detail] if finding.detail else []
        detail_lines = {ln.strip() for ln in finding.detail.splitlines()}
        evidence = [ln for ln in finding.evidence.splitlines()
                    if ln.strip() and ln.strip() not in detail_lines]
        body += [style.dim(ln) for ln in evidence[:8]]
        if len(evidence) > 8:
            body.append(style.dim(f"… +{len(evidence) - 8} more evidence "
                                  "lines (see --plain / --out report)"))
        out.append(style.card(
            f"{finding.plugin} · {finding.title}  "
            f"[{finding.confidence.value}]", body or ["—"],
            accent=PURPLE if finding.flags else "\033[36m"))
    top = [c for c, s in sorted(scores.items(), key=lambda kv: -kv[1])
           if s >= 0.8]
    if mode == "assisted":
        steps = assisted_next_steps(top)
    elif mode == "learning":
        steps = [f"{c}: {learning_note(c)}" for c in top]
    else:
        steps = ["Autonomous mode investigates only; it never submits flags."]
    out += ["", style.heading("Next steps"),
            *[f"  {style.violet('→')} {s}" for s in steps]]
    return "\n".join(out)


def _cmd_analyze(args: argparse.Namespace, disp: Display) -> int:
    if args.input.startswith(("http://", "https://")):
        data = VeToDConfig.from_env().fetch(args.input)
        artifact = Artifact(args.input, data, source="url-via-vetod")
    else:
        artifact = load_artifact(args.input)
        if args.extract_dir and artifact.path \
                and artifact.path.suffix.lower() == ".zip":
            files = safe_extract_zip(artifact.path, Path(args.extract_dir))
            if not disp.json:
                print(disp.style.success(
                    f"extracted {len(files)} files safely to "
                    f"{args.extract_dir}") if disp.pretty else
                    f"extracted {len(files)} files safely to {args.extract_dir}")
    with Spinner("pawn is investigating", enabled=disp.pretty):
        findings, report = analyze(artifact, args.challenge, args.points,
                                   tuple(args.prefix), Path(args.db),
                                   mode=args.mode)
    if args.out:
        Path(args.out).write_text(report)
    if disp.json:
        payload: dict[str, Any] = {
            "tool": "pwnpal", "version": __version__,
            "challenge": args.challenge, "points": args.points,
            "mode": args.mode,
            "artifact": {"name": artifact.name, "sha256": artifact.sha256,
                         "type": identify(artifact.content),
                         "source": artifact.source},
            "classification": classify(artifact),
            "flags": [f.to_dict() for fd in findings for f in fd.flags],
            "findings": [fd.to_dict() for fd in findings],
        }
        if args.out:
            payload["report_path"] = args.out
        print(json.dumps(payload, indent=2))
        return 0
    if disp.pretty:
        if not args.no_banner:
            disp.banner()
        print(_render_analyze(disp.style, artifact, args.challenge,
                              args.points, args.mode, findings))
        if args.out:
            print()
            print(disp.style.success(f"Markdown report → {args.out}"))
        return 0
    if args.out:
        print(f"report written to {args.out}")
    print(report)
    return 0


# ------------------------------------------------------------------ main
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    disp = Display(args)
    style = disp.style
    try:
        if args.cmd is None:
            disp.banner()
            parser.print_help()
            return 0
        if args.cmd == "analyze":
            return _cmd_analyze(args, disp)
        if args.cmd == "probe":
            config = VeToDConfig.from_env()
            with Spinner("probing via VeToD", enabled=disp.pretty):
                scope = tuple(args.scope_host)
                lines = probe_paths(
                    args.base_url, args.path, scope,
                    lambda url: config.fetch(url, allowed_hosts=scope),
                    RateLimiter(args.interval))
            if disp.json:
                print(json.dumps({"results": lines, "caveat": CAVEAT},
                                 indent=2))
            elif disp.pretty:
                disp.banner()
                print(style.card("⚑ VeToD probe (GET-only)", lines))
                print(style.dim(CAVEAT))
            else:
                for line in lines:
                    print(line)
                print(CAVEAT)
            return 0
        if args.cmd == "board":
            board_path = Path(args.file)
            board = TeamBoard.load(board_path)
            if args.action == "add":
                board.add(Challenge(args.name, args.points, args.category,
                                    args.status, args.owner, args.flag,
                                    args.notes))
            elif args.action == "update":
                fields = {k: v for k, v in
                          {"status": args.status, "owner": args.owner,
                           "flag": args.flag, "notes": args.notes}.items() if v}
                board.update(args.name, **fields)
            elif args.action == "timer":
                board.start_timer(int(args.hours * 3600))
            board.save(board_path)
            if disp.json:
                print(json.dumps({"score": board.score(),
                                  "remaining_seconds": board.remaining(),
                                  "challenges": [asdict(c) for c in
                                                 board.challenges]},
                                 indent=2))
            elif disp.pretty:
                disp.banner()
                rows = [[c.name, str(c.points), c.category, c.status,
                         c.owner or "—"] for c in
                        sorted(board.challenges, key=lambda x: -x.points)]
                print(style.heading(
                    f"Team board — {board.score()} pts banked"))
                print(style.table(
                    ["challenge", "pts", "category", "status", "owner"],
                    rows) if rows else style.dim("  board is empty, pal."))
                remaining = board.remaining()
                if remaining is not None:
                    print(style.warn(f"time remaining: "
                                     f"{remaining // 3600}h "
                                     f"{(remaining % 3600) // 60}m"))
            else:
                print(board.handoff())
            return 0
        if args.cmd == "learn":
            note = learning_note(args.category)
            if disp.json:
                print(json.dumps({"category": args.category, "note": note},
                                 indent=2))
            elif disp.pretty:
                disp.banner()
                print(style.card(f"♟ learn · {args.category}", [note],
                                 accent=PURPLE))
            else:
                print(note)
            return 0
        if args.cmd == "scaffold-plugin":
            print(scaffold_plugin(args.name))  # code stays code, undecorated
            return 0
        if args.cmd == "tools":
            infos = {name: tool_info(name)
                     for name in ("exiftool", "binwalk", "steghide")}
            if disp.json:
                print(json.dumps(
                    {"tools": {n: {"path": i.path, "version": i.version}
                               for n, i in infos.items()},
                     "caveat": CAVEAT}, indent=2))
            elif disp.pretty:
                disp.banner()
                print(style.heading("Tool adapters"))
                print(style.table(
                    ["tool", "status", "version", "path"],
                    [[name,
                      style.success("ready") if i.path
                      else style.warn("absent"),
                      i.version or "unknown", i.path or "—"]
                     for name, i in infos.items()]))
                print(style.dim(CAVEAT))
            else:
                for name, info in infos.items():
                    print(f"{name}: path={info.path} version={info.version}")
                print(CAVEAT)
            return 0
        if args.cmd == "wordlist":
            path, builtin = find_wordlist(args.wordlist)
            if disp.json:
                print(json.dumps({"path": str(path) if path else None,
                                  "builtin_words": len(builtin)}, indent=2))
            elif disp.pretty:
                disp.banner()
                print(style.card("♟ wordlist", [
                    str(path) if path
                    else f"built-in fallback ({len(builtin)} words)"]))
            else:
                print(path if path
                      else f"built-in fallback ({len(builtin)} words)")
            return 0
        if args.cmd == "ctfd-pull":
            with Spinner("pulling challenges from CTFd", enabled=disp.pretty):
                challenges = CTFdClient(args.base_url).pull_challenges()
            Path(args.out).write_text(json.dumps(challenges, indent=2))
            if disp.json:
                print(json.dumps({"count": len(challenges),
                                  "saved_to": args.out,
                                  "challenges": challenges}, indent=2))
            elif disp.pretty:
                disp.banner()
                print(style.heading(f"CTFd challenges ({len(challenges)})"))
                print(style.table(
                    ["id", "name", "pts", "category"],
                    [[str(c.get("id")), str(c.get("name")),
                      str(c.get("value")), str(c.get("category"))]
                     for c in challenges]))
                print(style.success(f"saved to {args.out}"))
            else:
                for c in challenges:
                    print(f"[{c.get('id')}] {c.get('name')} "
                          f"({c.get('value')} pts) {c.get('category')}")
                print(f"saved {len(challenges)} challenges to {args.out}")
            return 0
        if args.cmd == "ctfd-submit":
            if not args.i_verified:
                print(style.error("refused: pass --i-verified only for a "
                                  "flag you verified with the checker"),
                      file=sys.stderr)
                return 2
            print(style.card("⚑ confirm submission", [
                f"challenge  {args.challenge_id}",
                f"flag       {args.flag}",
                "one flag, one confirmation, 30s cooldown — no mass submits",
            ]) if disp.pretty else
                f"Challenge {args.challenge_id}\nFlag: {args.flag}")
            try:
                answer = input("Type SUBMIT to confirm: ")
            except EOFError:
                answer = ""
            if answer.strip() != "SUBMIT":
                print(style.warn("aborted — nothing submitted")
                      if disp.pretty else "aborted")
                return 2
            autonomous = os.environ.get("CTF_AUTONOMOUS") == "1"
            result = CTFdClient(args.base_url).submit(
                args.challenge_id, args.flag, confirmed=True,
                autonomous=autonomous)
            print(json.dumps(result, indent=2))
            return 0
        if args.cmd == "verify-evidence":
            store = EvidenceStore(Path(args.db))
            ok = store.verify(args.challenge, args.genesis_hash)
            store.close()
            if disp.json:
                print(json.dumps({"challenge": args.challenge, "ok": ok},
                                 indent=2))
            elif disp.pretty:
                print(style.success("evidence chain OK — untampered, pal")
                      if ok else style.error("evidence chain BROKEN"))
            else:
                print("evidence chain OK" if ok else "evidence chain BROKEN")
            return 0 if ok else 1
    except (ValueError, KeyError, OSError, RuntimeError) as exc:
        if os.environ.get("PWNPAL_DEBUG") == "1":
            raise
        print(style.error(f"♟ {exc}"), file=sys.stderr)
        print(style.dim("  (set PWNPAL_DEBUG=1 for the full traceback)"),
              file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
