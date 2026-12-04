"""Command line interface: log-sentinel <auth.log> [options]."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import timedelta

from . import __version__
from .core import detect, parse, summarize

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
RESET = "\033[0m"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="log-sentinel", description="Detect SSH brute force and suspicious logins in auth logs.")
    p.add_argument("logs", nargs="*", help="auth.log / secure files (default: stdin)")
    p.add_argument("-t", "--threshold", type=int, default=5, help="failed logins that make a brute-force burst (default 5)")
    p.add_argument("-w", "--window", type=int, default=5, help="max minutes between failures in one burst (default 5)")
    p.add_argument("-u", "--enum-users", type=int, default=4, help="distinct usernames from one IP that flag enumeration (default 4)")
    p.add_argument("-y", "--year", type=int, help="year for syslog timestamps without one (default: current year)")
    p.add_argument("-f", "--format", choices=["table", "json", "csv"], default="table")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def read_lines(paths: list[str]):
    if not paths:
        yield from sys.stdin
        return
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            yield from fh


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    events = list(parse(read_lines(args.logs), args.year))
    alerts = detect(events, args.threshold, timedelta(minutes=args.window), args.enum_users)

    if args.format == "json":
        print(json.dumps({"summary": summarize(events), "alerts": [a.to_dict() for a in alerts]}, indent=2))
    elif args.format == "csv":
        w = csv.writer(sys.stdout)
        w.writerow(["severity", "rule", "ip", "first_seen", "last_seen", "count", "users", "detail"])
        for a in alerts:
            w.writerow([a.severity, a.rule, a.ip, a.first_seen, a.last_seen, a.count, ";".join(a.users), a.detail])
    else:
        color = sys.stdout.isatty() and not args.no_color
        s = summarize(events)
        print(f"Parsed {s['events']} sshd events: {s['by_kind']}")
        if not alerts:
            print("No alerts.")
        for a in alerts:
            sev = a.severity.upper()
            if color:
                sev = f"{COLORS[a.severity]}{sev}{RESET}"
            print(f"[{sev}] {a.rule:<26} {a.ip:<16} {a.first_seen:%Y-%m-%d %H:%M:%S}  {a.detail}")
    return 2 if any(a.severity in ("critical", "high") for a in alerts) else 0


if __name__ == "__main__":
    raise SystemExit(main())
