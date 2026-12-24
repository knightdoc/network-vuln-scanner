# Network Vulnerability Scanner

> **Working title — name to be decided.**
> A safe, report-first network scanner for networking and cybersecurity teams.

Network Vulnerability Scanner helps teams test networks they own or are explicitly authorized to assess. It discovers assets and services, runs safe vulnerability and misconfiguration checks, and produces a clear report: what was found, how serious it is, the evidence behind it, and how to fix it.

> ⚠️ **Authorized use only.** Only scan systems and networks you own or have explicit written permission to test. See [Safety and Authorized Use](docs/safety-and-authorized-use.md).

## Status

✅ **v0.4 history + drift is working** on Linux (built and tested for Parrot Linux). It scans an authorized scope, collects service/banner/HTTP/TLS/SMB detail, flags risky services and misconfigurations (TLS, HTTP, SMBv1/signing, DNS/email posture), explains each finding with platform fix steps, verifies fixes with `netscan recheck` proof records, and tracks change over time with opt-in local scan history (`--save-history`, `netscan history`, `netscan diff`: new/fixed/regressed/persistent findings plus network drift). Reports are professional HTML plus JSON. Later roadmap items are marked *planned*.

## Why this project?

Plenty of tools can scan. Fewer produce a report a team can actually act on. This project focuses on:

- **Evidence-backed findings** — every result shows what was observed, with a confidence level
- **Honest severity** — banner-based version matches are labeled “potentially affected — verify,” never presented as proven vulnerabilities
- **Remediation guidance** — each finding includes concrete fix steps
- **Change tracking** — scan-to-scan diffs show what was fixed, what is new, and what regressed
- **Safe by default** — no exploitation, no credential brute-forcing, rate-limited so fragile devices are not knocked over

## Planned features

### Discovery & inventory
- Host discovery within an explicitly defined scope
- Open TCP port and service/banner identification
- New-device and new-port alerts via scan diffs

### Safe checks
- Risky exposed services (Telnet, FTP, SMBv1, unauthenticated databases, exposed admin panels)
- TLS issues: expired/self-signed certificates, weak protocols and ciphers
- HTTP issues: missing security headers, directory listing, default pages
- DNS/email posture: SPF, DKIM, DMARC, open DNS recursion

### Vulnerability intelligence
- Service/version mapping to known CVEs (NVD/OSV) with confidence labels
- Prioritization using CVSS plus exposure context (internet-facing vs. internal)
- Authenticated checks later, using credentials from a secret store — never hardcoded

### Reporting
- Executive summary with risk score and top issues
- Findings with severity, host, evidence, remediation, and references
- HTML/PDF for people; JSON/CSV for ticketing and SIEM tools
- Remediation tracking: open / fixed / accepted-risk, verified by re-scan

## Documentation

| Document | What it covers |
| --- | --- |
| [Installation & First Test](docs/installation.md) | Step-by-step Parrot/Linux setup and first scan |
| [Project Brief](PROJECT_BRIEF.md) | Vision, scope, and open decisions |
| [Architecture](docs/architecture.md) | Modules, data flow, and plugin design |
| [Check Catalog](docs/check-catalog.md) | Every planned check, severity, and evidence |
| [Reporting](docs/reporting.md) | Report structure and finding format |
| [Roadmap](docs/roadmap.md) | Milestones from v0.1 to v1.0 |
| [Application Roadmap](docs/application-roadmap.md) | CLI-to-desktop-app plan: Linux-first GUI, Windows later |
| [Differentiation Strategy](docs/differentiation.md) | How this tool elevates beyond similar scanners |
| [Close the Loop](docs/close-the-loop.md) | Find → explain → fix → recheck → prove workflow |
| [Safety & Authorized Use](docs/safety-and-authorized-use.md) | Rules of engagement for scanning |
| [Development](docs/development.md) | Local setup, testing, and lab targets |
| [Contributing](CONTRIBUTING.md) | How to collaborate on this repo |

## Roadmap at a glance

- **v0.1** ✅ — Inventory scanner: scoped targets, common-port TCP scan, banner grab, JSON + HTML report
- **v0.2** ✅ — Safe checks pack: TLS, HTTP, SMB, risky services, DNS/email posture (`--domain`)
- **v0.3** ✅ — Close-the-loop guidance + `netscan recheck` proof
- **v0.4** ✅ — History + drift: SQLite scan store, diffs, regression detection
- **v0.5** — CVE enrichment with real-risk priority, desktop GUI
- **v1.0** — Scheduled scans, authenticated checks, PDF reports, ticketing export

See the full [roadmap](docs/roadmap.md) for details.

## Quick start (Parrot Linux / Debian-based Linux)

```bash
git clone https://github.com/knightdoc/network-vuln-scanner.git
cd network-vuln-scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
netscan --version
```

Create a scope file listing **only** targets you own or are explicitly authorized to test:

```text
# scope.txt
192.168.1.0/24
lab-server.local
```

Then scan and generate reports:

```bash
netscan scan --scope scope.txt --authorized \
    --report report.html --json report.json
```

Useful options: `--ports common` (default), `--ports 22,80,443`, `--ports 1-1024`,
`--timeout`, `--concurrency`, and `--rate` to control scan speed/gentleness.
The tool refuses to scan without `--authorized`, and caps scope size by default.

Open `report.html` for the full report: executive summary, findings by severity
with evidence and fix steps, detailed host/port inventory, and scope/methodology.
A sample generated against a local lab target is in
[`examples/sample-report.html`](examples/sample-report.html).

## Contributing

Contributions, ideas, and lab testing are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first — especially the safety rules for checks. All testing must happen in your own lab or on systems you are authorized to test.

## Security

Found a security issue in this tool itself? See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). You may use, modify, and distribute this software under the terms of that license, including for commercial purposes, with attribution.
