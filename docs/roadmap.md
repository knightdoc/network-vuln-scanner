# Roadmap

## v0.1 — Inventory scanner
- [ ] Scope file parsing and validation (authorized targets only)
- [ ] TCP connect scan of common ports with rate/concurrency limits
- [ ] Banner grabbing and service identification
- [ ] JSON findings output + basic HTML report
- [ ] Lab test target with known open services

## v0.2 — Safe checks pack
- [ ] TLS checks (expiry, self-signed, weak protocols/ciphers)
- [ ] HTTP security headers and directory listing
- [ ] Risky service flags (Telnet, FTP, SMBv1, exposed databases/admin panels)
- [ ] DNS/email posture (SPF, DKIM, DMARC, open recursion)

## v0.3 — CVE enrichment & scoring
- [ ] Service/version → CVE mapping via NVD/OSV
- [ ] Confidence labels and CVSS + exposure prioritization
- [ ] Executive summary with risk score

## v0.4 — History & remediation
- [ ] SQLite scan history
- [ ] Scan-to-scan diffs (new / fixed / regressed)
- [ ] Remediation status tracking with re-scan verification

## v1.0 — Team-ready
- [ ] Scheduled scans and notifications
- [ ] Authenticated checks (credentials from a secret store)
- [ ] PDF reports, CSV/ticketing export
- [ ] Documentation site and release process
