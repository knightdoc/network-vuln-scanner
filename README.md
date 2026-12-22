# Network Vulnerability Scanner

> **Working title — name to be decided.**
> A safe, report-first network scanner for networking and cybersecurity teams.

Network Vulnerability Scanner helps teams test networks they own or are explicitly authorized to assess. It discovers assets and services, runs safe vulnerability and misconfiguration checks, and produces a clear report: what was found, how serious it is, the evidence behind it, and how to fix it.

> ⚠️ **Authorized use only.** Only scan systems and networks you own or have explicit written permission to test. See [Safety and Authorized Use](docs/safety-and-authorized-use.md).

## Status

🚧 **Early development — concept and MVP design.** The architecture, check catalog, and roadmap are documented; the v0.1 inventory scanner is the first build milestone. Features below marked *planned* are not implemented yet.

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
| [Project Brief](PROJECT_BRIEF.md) | Vision, scope, and open decisions |
| [Architecture](docs/architecture.md) | Modules, data flow, and plugin design |
| [Check Catalog](docs/check-catalog.md) | Every planned check, severity, and evidence |
| [Reporting](docs/reporting.md) | Report structure and finding format |
| [Roadmap](docs/roadmap.md) | Milestones from v0.1 to v1.0 |
| [Safety & Authorized Use](docs/safety-and-authorized-use.md) | Rules of engagement for scanning |
| [Development](docs/development.md) | Local setup, testing, and lab targets |
| [Contributing](CONTRIBUTING.md) | How to collaborate on this repo |

## Roadmap at a glance

- **v0.1** — Inventory scanner: scoped targets, common-port TCP scan, banner grab, JSON + HTML report
- **v0.2** — Safe checks pack: TLS, HTTP headers, risky services, DNS/email posture
- **v0.3** — CVE enrichment and severity scoring
- **v0.4** — Scan history, diffs, and remediation tracking
- **v1.0** — Scheduled scans, authenticated checks, PDF reports, ticketing export

See the full [roadmap](docs/roadmap.md) for details.

## Quick start

Coming with v0.1. The intended interface:

```bash
# Scan only targets listed in an explicit scope file
netscan scan --scope examples/scope.example.txt --report report.html
```

## Contributing

Contributions, ideas, and lab testing are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first — especially the safety rules for checks. All testing must happen in your own lab or on systems you are authorized to test.

## Security

Found a security issue in this tool itself? See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). You may use, modify, and distribute this software under the terms of that license, including for commercial purposes, with attribution.
