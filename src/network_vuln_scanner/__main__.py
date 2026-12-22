"""CLI entry point. The v0.1 inventory scanner lands here."""

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="Safe, report-first network scanner for authorized testing only.",
    )
    parser.add_argument("--version", action="store_true", help="print version and exit")
    args = parser.parse_args()

    if args.version:
        from . import __version__

        print(f"netscan {__version__}")
        return

    print("netscan is in early development — see docs/roadmap.md for the v0.1 plan.")
    print("Reminder: only scan networks you own or are explicitly authorized to test.")


if __name__ == "__main__":
    main()
