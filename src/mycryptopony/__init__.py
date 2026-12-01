"""MyCryptoPony: a personal terminal cockpit for file cryptography tools."""

from __future__ import annotations

import argparse
import json

from .doctor import doctor_data, doctor_report, missing_tools

__version__ = "0.1.0"


def main() -> None:
    """CLI entry point: run the TUI or print a diagnostic/inventory report."""
    parser = argparse.ArgumentParser(
        prog="mycryptopony",
        description="A terminal cockpit for age, minisign, mat2, rhash and croc.",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="report tool versions, config state and key warnings, then exit",
    )
    parser.add_argument(
        "--inventory",
        action="store_true",
        help="print the local cryptographic inventory as JSON and exit",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable output with --doctor or --inventory",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args()

    if args.json and not (args.doctor or args.inventory):
        parser.error("--json requires --doctor or --inventory")

    if args.doctor:
        if args.json:
            print(json.dumps(doctor_data(), ensure_ascii=False))
        else:
            print(doctor_report(), end="")
        if missing_tools():
            raise SystemExit(1)
        return

    if args.inventory:
        from .inventory import load_records, records_as_json

        print(records_as_json(load_records()))
        return

    from .app import MyCryptoPonyApp

    MyCryptoPonyApp().run()
