"""Command-line interface: python -m yaralite ..."""

import argparse
import sys

from .scanner import load_rules, scan_path
from . import report


def build_parser():
    parser = argparse.ArgumentParser(
        prog="yaralite",
        description="YaraLite: a small YARA-compatible pattern-matching engine "
                    "(learning project, synthetic test data only).")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a file or directory")
    scan.add_argument("target", help="file or directory to scan")
    scan.add_argument("--rules", default="rules",
                      help=".yar file or directory of rules (default: ./rules)")
    scan.add_argument("--format", choices=["text", "json", "sarif"],
                      default="text", help="output format")
    scan.add_argument("--output", help="write report to a file instead of stdout")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        rules = load_rules(args.rules)
        results = scan_path(args.target, rules)
        rendered = {
            "text": report.to_text,
            "json": report.to_json,
            "sarif": report.to_sarif,
        }[args.format](results)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(rendered + "\n")
            print("report written to %s" % args.output)
        else:
            print(rendered)
        return 1 if any(r["matches"] for r in results) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
