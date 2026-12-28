"""Command-line interface for the iPhone Guardian Companion Forensics Scanner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from guardian_forensics.scanner import load_iocs, scan_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="guardian-forensics",
        description="Local-only iPhone backup & sysdiagnose IOC scanner (companion to iPhone Guardian).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_cmd = subparsers.add_parser(
        "scan",
        help="Scan an unpacked iPhone backup or sysdiagnose directory for IOCs and profiles.",
    )
    scan_cmd.add_argument("target", type=Path, help="Path to unpacked backup or sysdiagnose directory.")
    scan_cmd.add_argument(
        "--iocs",
        type=Path,
        default=None,
        help="Optional path to JSON file containing 'domains' and 'processes' lists.",
    )
    scan_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path to write JSON report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        domains, processes = load_iocs(args.iocs)
        report = scan_directory(args.target, domain_iocs=domains, process_iocs=processes)
        payload = report.to_dict()

        if args.output:
            args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(json.dumps(payload, indent=2))

        return 1 if report.findings else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
