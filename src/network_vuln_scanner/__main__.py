"""CLI entry point.

Example (Parrot Linux / any Linux):
    netscan scan --scope scope.txt --authorized \
        --report report.html --json report.json
"""

import argparse
import sys

from . import __version__
from .models import ScanResult
from .recheck import load_report, recheck_finding, select_finding, write_proof
from .report import write_html_report, write_json_report
from .scanner import scan_targets
from .scope import load_scope_file, parse_ports, parse_scope


def _print_summary(scan: ScanResult) -> None:
    summary = scan.summary()
    counts = summary["findings_by_severity"]
    print()
    print("=" * 64)
    print("  NETWORK SCAN SUMMARY")
    print("=" * 64)
    print(f"  Hosts in scope:     {summary['hosts_in_scope']}")
    print(f"  Hosts responding:   {summary['hosts_responding']}")
    print(f"  Open ports found:   {summary['open_ports']}")
    print(
        "  Findings:           "
        f"{summary['findings_total']} "
        f"(critical {counts['critical']}, high {counts['high']}, "
        f"medium {counts['medium']}, low {counts['low']}, info {counts['info']})"
    )
    print("-" * 64)
    for host in scan.hosts:
        label = host.ip + (f" ({host.hostname})" if host.hostname else "")
        if host.open_ports:
            ports = ", ".join(f"{p.port}/{p.service}" for p in host.open_ports)
            print(f"  {label:<40} {ports}")
        else:
            print(f"  {label:<40} no open ports ({host.status})")
    if scan.findings:
        print("-" * 64)
        print("  TOP FINDINGS")
        for finding in scan.findings[:10]:
            location = finding.host + (f":{finding.port}" if finding.port else "")
            print(f"  [{finding.severity.value.upper():<8}] {finding.title} — {location}")
    print("=" * 64)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="Safe, report-first network scanner for authorized testing only.",
    )
    parser.add_argument("--version", action="store_true", help="print version and exit")
    sub = parser.add_subparsers(dest="command")

    scan_parser = sub.add_parser("scan", help="scan an authorized scope and write reports")
    scan_parser.add_argument("--scope", help="file with one authorized target per line")
    scan_parser.add_argument(
        "--target", action="append", default=[],
        help="single authorized target (IP, CIDR, range, or hostname); repeatable",
    )
    scan_parser.add_argument(
        "--authorized", action="store_true",
        help="confirm you own these targets or have explicit permission to test them",
    )
    scan_parser.add_argument(
        "--ports", default="common",
        help="'common' (default), a list like 22,80,443, or a range like 1-1024",
    )
    scan_parser.add_argument("--timeout", type=float, default=1.0, help="per-connection timeout seconds")
    scan_parser.add_argument("--concurrency", type=int, default=100, help="parallel connections")
    scan_parser.add_argument("--rate", type=float, default=200.0, help="max new connections per second")
    scan_parser.add_argument("--max-hosts", type=int, default=1024, help="safety cap on expanded scope size")
    scan_parser.add_argument(
        "--domain", action="append", default=[],
        help="domain you own to check SPF/DMARC/DKIM posture for; repeatable",
    )
    scan_parser.add_argument(
        "--dns-server", default="1.1.1.1",
        help="resolver for domain posture checks (default 1.1.1.1)",
    )
    scan_parser.add_argument("--report", default="netscan-report.html", help="HTML report path")
    scan_parser.add_argument("--json", default="netscan-report.json", help="JSON report path")

    recheck_parser = sub.add_parser(
        "recheck", help="re-test one finding from a previous report and record proof"
    )
    recheck_parser.add_argument("--report", required=True, help="previous JSON report path")
    recheck_parser.add_argument("--finding", required=True, help="finding ID, e.g. HTTP-002")
    recheck_parser.add_argument("--host", default="", help="host/domain of the finding")
    recheck_parser.add_argument("--port", type=int, default=None, help="port of the finding")
    recheck_parser.add_argument(
        "--authorized", action="store_true",
        help="confirm you own this target or have explicit permission to test it",
    )
    recheck_parser.add_argument("--timeout", type=float, default=2.0)
    recheck_parser.add_argument("--dns-server", default="1.1.1.1")
    recheck_parser.add_argument(
        "--proof", default="netscan-proof.json", help="proof JSON output path"
    )

    args = parser.parse_args(argv)
    if args.version:
        print(f"netscan {__version__}")
        return 0
    if args.command == "recheck":
        if not args.authorized:
            print(
                "Refusing to recheck without --authorized.\n"
                "Only test targets you own or have explicit written permission to test.",
                file=sys.stderr,
            )
            return 2
        try:
            report = load_report(args.report)
            original = select_finding(report, args.finding, args.host, args.port)
            proof = recheck_finding(
                original, timeout=args.timeout, dns_server=args.dns_server
            )
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        write_proof(proof, args.proof)
        location = proof["host"] + (f":{proof['port']}" if proof["port"] else "")
        print(f"Recheck {proof['finding_id']} ({proof['title']}) on {location}")
        print(f"  Before: {proof['before']['evidence']}")
        print(f"  After:  {proof['after']['evidence']}")
        print(f"  Verdict: {proof['verdict'].upper().replace('_', ' ')}")
        print(f"  Proof: {args.proof} (sha256 {proof['proof_hash'][:16]}…)")
        return 0 if proof["verdict"] == "fixed" else 1
    if args.command != "scan":
        parser.print_help()
        return 0

    if not args.authorized:
        print(
            "Refusing to scan without --authorized.\n"
            "Only scan networks you own or have explicit written permission to test, "
            "then re-run with --authorized to confirm.",
            file=sys.stderr,
        )
        return 2
    if not args.scope and not args.target:
        print("Provide --scope <file> and/or --target <target>.", file=sys.stderr)
        return 2

    try:
        entries: list[str] = []
        targets = []
        if args.scope:
            entries, targets = load_scope_file(args.scope, max_hosts=args.max_hosts)
        if args.target:
            entries.extend(args.target)
            known = {t.ip for t in targets}
            targets.extend(
                t for t in parse_scope(args.target, max_hosts=args.max_hosts)
                if t.ip not in known
            )
        ports = parse_ports(args.ports)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Scanning {len(targets)} host(s) × {len(ports)} port(s) — authorized scope only…")
    scan = scan_targets(
        targets, entries, ports,
        timeout=args.timeout, concurrency=args.concurrency, rate=args.rate,
        domains=args.domain, dns_server=args.dns_server,
    )
    write_html_report(scan, args.report)
    write_json_report(scan, args.json)
    _print_summary(scan)
    print(f"  HTML report: {args.report}")
    print(f"  JSON report: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
