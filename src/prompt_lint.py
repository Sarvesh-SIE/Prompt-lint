#!/usr/bin/env python3
"""prompt-lint - check an AI prompt for problems BEFORE sending it to an LLM.

Runs fully offline with the standard library only.

Usage:
  python src/prompt_lint.py path/to/prompt.txt
  python src/prompt_lint.py --text "Your prompt here"
  cat prompt.txt | python src/prompt_lint.py

Exit codes:
  0 = clean (no errors; with --strict also no warnings)
  1 = errors found (secrets are always errors) or --strict and warnings found
  2 = usage / input problem (file not found, no input)
"""
import argparse
import json
import os
import sys

from rules import ERROR, INFO, WARNING, lint

RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
COLORS = {ERROR: "\033[31;1m", WARNING: "\033[33;1m", INFO: "\033[36m"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="prompt-lint", description="Lint an AI prompt locally before sending it to an LLM.")
    p.add_argument("file", nargs="?", help="path to a prompt file (or pipe text via stdin)")
    p.add_argument("--text", help="lint this text instead of a file")
    p.add_argument("--vars", help="comma-separated required placeholders, e.g. input,tone")
    p.add_argument("--max-tokens", type=int, default=2000, help="warn above this estimated token count (default: 2000)")
    p.add_argument("--strict", action="store_true", help="treat warnings as errors (exit 1) - good for CI")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    return p


def read_input(args, parser):
    """Return (source_name, text). Priority: --text, then file, then stdin."""
    if args.text is not None:
        return "<--text>", args.text
    if args.file:
        try:
            with open(args.file, encoding="utf-8", errors="replace") as fh:
                return args.file, fh.read()
        except OSError as exc:
            print(f"prompt-lint: cannot read '{args.file}': {exc.strerror}", file=sys.stderr)
            sys.exit(2)
    if not sys.stdin.isatty():
        return "<stdin>", sys.stdin.read()
    parser.print_help(sys.stderr)
    sys.exit(2)


def exit_code(findings, strict: bool) -> int:
    if any(f.severity == ERROR for f in findings):
        return 1
    if strict and any(f.severity == WARNING for f in findings):
        return 1
    return 0


def print_report(source, findings, tokens, strict, color):
    def c(sev, s):
        return f"{COLORS[sev]}{s}{RESET}" if color else s

    def dim(s):
        return f"{DIM}{s}{RESET}" if color else s

    print(f"prompt-lint: {source}\n")
    for sev in (ERROR, WARNING, INFO):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        print(c(sev, f"{sev} ({len(group)})"))
        for f in group:
            where = f"line {f.line}" if f.line else "prompt"
            print(f"  {where:<8} [{f.rule}] {f.message}")
            print(dim(f"           fix: {f.fix}"))
        print()

    counts = {s: sum(1 for f in findings if f.severity == s) for s in (ERROR, WARNING, INFO)}
    failed = exit_code(findings, strict) == 1
    status = c(ERROR, "FAILED") if failed else c(INFO, "PASSED")
    print(f"{counts[ERROR]} error(s), {counts[WARNING]} warning(s), {counts[INFO]} info | ~{tokens} tokens | {status}")


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    source, text = read_input(args, parser)

    required = [v.strip() for v in args.vars.split(",") if v.strip()] if args.vars is not None else None
    findings, tokens = lint(text, required, args.max_tokens)
    code = exit_code(findings, args.strict)

    if args.json:
        counts = {s.lower(): sum(1 for f in findings if f.severity == s) for s in (ERROR, WARNING, INFO)}
        print(json.dumps({
            "source": source,
            "passed": code == 0,
            "exit_code": code,
            "strict": args.strict,
            "estimated_tokens": tokens,
            "summary": counts,
            "findings": [f.to_dict() for f in findings],
        }, indent=2))
    else:
        if os.name == "nt":
            os.system("")  # enables ANSI colors in older Windows terminals
        color = not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()
        print_report(source, findings, tokens, args.strict, color)
    return code


if __name__ == "__main__":
    sys.exit(main())
