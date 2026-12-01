"""MyCryptoPony: a personal terminal cockpit for file cryptography tools."""

from __future__ import annotations

import argparse

from .doctor import doctor_report

__version__ = "0.1.0"


def main() -> None:
    """CLI entry point: run the TUI or print a tool-availability report."""
    parser = argparse.ArgumentParser(
        prog="mycryptopony",
        description="A terminal cockpit for age, minisign, mat2, rhash and croc.",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="report which external tools are available and exit",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args()

    if args.doctor:
        print(doctor_report())
        return

    from .app import MyCryptoPonyApp

    MyCryptoPonyApp().run()
