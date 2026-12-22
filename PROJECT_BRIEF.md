# Network Vulnerability Scanner — Project Brief

Owner: Aaron, with Dash
Started: 2026-12-21
Status: Concept / MVP design

## Vision
A tool networking and cybersecurity teams can run against networks they own or are explicitly authorized to test. It discovers assets and services, runs safe vulnerability and misconfiguration checks, and produces a clear report: what was found, how serious it is, evidence, and how to fix it.

## Non-negotiable safety rules
- Authorized targets only. The tool should require an explicit target scope (allowlist file or confirmation) before scanning.
- Safe checks by default: no exploitation, no credential brute-forcing, no denial-of-service style traffic.
- Rate limiting and concurrency caps, with a "gentle" mode for fragile devices (printers, OT/IoT).
- Every finding carries evidence and a confidence level, so banner-based guesses are never presented as proven vulnerabilities.
- Credentials, if ever used for authenticated checks, come from a vault/secret store — never hardcoded or logged.

## What it could check

### 1. Asset & service inventory
- Host discovery on a defined subnet, hostname/MAC/vendor where available
- Open TCP ports, service/banner identification, OS fingerprint hints
- "New device appeared" and "new port opened" diffs between scans

### 2. Exposure & misconfiguration
- Risky services exposed: Telnet, FTP, SMBv1, unauthenticated databases, exposed admin panels
- TLS: expired/self-signed certs, weak protocols (SSLv3/TLS 1.0/1.1), weak ciphers
- HTTP: missing security headers, directory listing, default pages
- DNS/email posture for a domain: SPF, DKIM, DMARC, open DNS recursion
- SNMP community strings, UPnP exposure, mDNS/SSDP leakage (lab-safe checks)

### 3. Vulnerability intelligence
- Map service + version to known CVEs (NVD/OSV feeds), clearly labeled as "potentially affected — verify"
- Prioritize with CVSS + exposure context (internet-facing vs. internal-only)
- Later: authenticated checks (SSH/WinRM with provided creds) to confirm patch levels accurately

### 4. Reporting — the differentiator
- Executive summary: risk score, top issues, trend vs. last scan
- Findings table: severity, host, port, evidence, remediation steps, references
- Export: HTML/PDF for humans, JSON/CSV for ticketing/SIEM
- Remediation tracking: open / fixed / accepted-risk, with re-scan verification

## Suggested architecture
- Language: Python for the MVP (fast to build, great libraries); consider Go later for a single-binary agent.
- Modules: `discovery` → `portscan` → `checks/` (one plugin per check) → `enrich` (CVE lookup) → `report`
- Plugin interface so each check is a small, testable file returning structured findings.
- Storage: SQLite for scan history and diffing; JSON findings as the internal format.
- Orchestrate proven engines where sensible (e.g. Nmap for discovery) instead of reinventing them, while keeping our own checks/reporting layer as the product.

## MVP roadmap
- **v0.1 — Inventory scanner:** target a subnet/host list, TCP connect scan of common ports, banner grab, JSON + HTML report.
- **v0.2 — Safe checks pack:** TLS checks, HTTP headers, risky-service flags, DNS/email posture.
- **v0.3 — CVE enrichment + scoring:** version-to-CVE mapping with confidence labels, severity scoring.
- **v0.4 — History & diffs:** SQLite store, "what changed since last scan", remediation status.
- **v1.0 — Team-ready:** scheduled scans, authenticated checks, PDF reports, API/ticketing export.

## Lab testing plan
- Test only in Aaron's isolated home lab and against intentionally vulnerable lab VMs (e.g. DVWA, OWASP Juice Shop, Metasploitable) on a segmented network.
- Build a small "known-bad" test target (old TLS, Telnet open, missing headers) so every check has a positive and negative test case.

## Open decisions for Aaron
1. First audience: home-lab users, small IT teams, or security teams?
2. Language: Python MVP, or Go from the start?
3. Internal network scanning first, external/domain posture first, or both?
4. CLI tool first, or web dashboard from day one?
