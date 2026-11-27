"""Command-line interface for mantra-pariksha."""

from __future__ import annotations

import argparse
import getpass
import json
import math
import os
import sys
from typing import Iterable, List, Optional, TextIO

from . import __version__
from .analysis import analyze, Report
from .breach import BreachCheckError, pwned_count
from .generate import generate

SCORE_COLORS = ["31;1", "31", "33", "32", "32;1"]


class Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, t): return self.c("1", t)
    def dim(self, t): return self.c("2", t)
    def red(self, t): return self.c("31;1", t)


def _color_ok(args, stream) -> bool:
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _bar(score: int) -> str:
    return "[" + "#" * (score + 1) * 4 + "." * (4 - score) * 4 + "]"


def render(rep: Report, style: Style, show: bool, label: str = "") -> str:
    out: List[str] = []
    head = f"{label}  " if label else ""
    rating = style.c(SCORE_COLORS[rep.score],
                     f"{rep.label.upper()} ({rep.score}/4)")
    out.append(f"{head}{_bar(rep.score)} {rating}")
    out.append(f"  length            {rep.length}")
    out.append(f"  character sets    {', '.join(rep.classes) or '-'}")
    out.append(f"  naive entropy     {rep.naive_bits:.1f} bits")
    out.append(f"  pattern entropy   {rep.bits:.1f} bits  "
               f"(~10^{math.log10(max(rep.guesses, 1)):.1f} guesses)")
    if rep.breach_count is not None:
        if rep.breach_count:
            out.append("  breaches          " + style.red(
                f"seen {rep.breach_count:,} times in known breaches"))
        else:
            out.append("  breaches          not found in Have I Been Pwned")
    if rep.sequence:
        out.append("")
        out.append(style.bold("  patterns found"))
        w = max(len(m.kind) for m in rep.sequence)
        for m in rep.sequence:
            where = f"chars {m.i + 1}-{m.j + 1}"
            tok = f"  '{m.token}'" if show else ""
            out.append(f"    {m.kind:<{w}}  {where:<12} {m.describe()}{tok}")
    out.append("")
    out.append(style.bold("  estimated time to crack"))
    w = max(len(a) for a, _, _, _ in rep.crack_times)
    for name, desc, _, human in rep.crack_times:
        out.append(f"    {name:<{w}}  {human:<20} {style.dim(desc)}")
    if rep.feedback:
        out.append("")
        out.append(style.bold("  suggestions"))
        for tip in rep.feedback:
            out.append(f"    - {tip}")
    return "\n".join(out) + "\n"


def _read_passwords(args, err: TextIO) -> List[str]:
    if args.stdin:
        return [line.rstrip("\r\n") for line in sys.stdin
                if line.rstrip("\r\n")]
    try:
        pw = getpass.getpass("Password to audit (input hidden): ")
    except (EOFError, KeyboardInterrupt):
        err.write("\n")
        return []
    return [pw] if pw else []


def cmd_audit(args, out: TextIO) -> int:
    passwords = _read_passwords(args, sys.stderr)
    if not passwords:
        print("mantra-pariksha: no password given", file=sys.stderr)
        return 2
    style = Style(_color_ok(args, out) and not args.json)
    reports = []
    worst = 0
    for pw in passwords:
        rep = analyze(pw)
        if args.breach:
            try:
                rep.breach_count = pwned_count(pw)
            except BreachCheckError as exc:
                print(f"mantra-pariksha: warning: {exc}", file=sys.stderr)
        weak = rep.score < args.min_score or bool(rep.breach_count)
        worst = max(worst, 1 if weak else 0)
        reports.append(rep)

    if args.json:
        payload = [r.to_dict(args.show) for r in reports]
        out.write(json.dumps(payload if len(payload) > 1 else payload[0],
                             indent=2) + "\n")
    else:
        for n, rep in enumerate(reports, start=1):
            label = f"#{n}" if len(reports) > 1 else ""
            if n > 1:
                out.write("\n")
            out.write(render(rep, style, args.show, label))
    return worst


def cmd_generate(args, out: TextIO) -> int:
    try:
        phrases = [generate(args.words, args.separator, args.capitalize,
                            args.digit, args.symbol)
                   for _ in range(args.count)]
    except ValueError as exc:
        print(f"mantra-pariksha: error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        out.write(json.dumps([{"passphrase": p.text,
                               "entropy_bits": round(p.entropy_bits, 1)}
                              for p in phrases], indent=2) + "\n")
        return 0
    for p in phrases:
        out.write(p.text + "\n")
    bits = phrases[0].entropy_bits
    sys.stderr.write(f"({bits:.1f} bits of entropy each; "
                     f"{args.words} words from the EFF 7776-word list)\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="mantra-pariksha",
        description="Audit password strength offline (entropy, patterns, "
                    "crack-time estimates), optionally check Have I Been "
                    "Pwned via k-anonymity, and generate passphrases.")
    ap.add_argument("-V", "--version", action="version",
                    version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command")

    a = sub.add_parser("audit", help="analyze a password (default command)",
                       description="Analyze a password. By default it is "
                                   "read with a hidden prompt; it is never "
                                   "echoed unless --show is given.")
    a.add_argument("--stdin", action="store_true",
                   help="read passwords from stdin, one per line")
    a.add_argument("--breach", action="store_true",
                   help="check Have I Been Pwned (sends only the first 5 "
                        "hex chars of the SHA-1 hash)")
    a.add_argument("--min-score", type=int, default=3, choices=range(0, 5),
                   help="exit 1 when the score is below this (default 3)")
    a.add_argument("--show", action="store_true",
                   help="show matched pattern text in the output")
    a.add_argument("--json", action="store_true", help="JSON output")
    a.add_argument("--no-color", action="store_true", help="disable color")
    a.set_defaults(func=cmd_audit)

    g = sub.add_parser("generate", help="generate random passphrases",
                       description="Generate passphrases from the EFF large "
                                   "wordlist using the secrets module.")
    g.add_argument("-w", "--words", type=int, default=6,
                   help="words per passphrase (default 6, ~77 bits)")
    g.add_argument("-n", "--count", type=int, default=1,
                   help="how many passphrases (default 1)")
    g.add_argument("-s", "--separator", default="-",
                   help="word separator (default '-')")
    g.add_argument("--capitalize", action="store_true",
                   help="capitalize each word")
    g.add_argument("--digit", action="store_true",
                   help="append a random digit to a random word")
    g.add_argument("--symbol", action="store_true",
                   help="append a random symbol to a random word")
    g.add_argument("--json", action="store_true", help="JSON output")
    g.set_defaults(func=cmd_generate)
    return ap


def main(argv: Optional[Iterable[str]] = None, out: TextIO = None) -> int:
    out = out or sys.stdout
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("audit", "generate", "-h", "--help",
                                   "-V", "--version"):
        argv.insert(0, "audit")
    args = build_parser().parse_args(argv)
    if getattr(args, "count", 1) < 1:
        print("mantra-pariksha: error: --count must be >= 1", file=sys.stderr)
        return 2
    return args.func(args, out)
