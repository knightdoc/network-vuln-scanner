# Roadmap

## v0.1 — Inventory scanner ✅
- [x] Scope file parsing and validation (authorized targets only)
- [x] TCP connect scan of common ports with rate/concurrency limits
- [x] Banner grabbing and service identification
- [x] JSON findings output + basic HTML report
- [x] Lab test target with known open services

## v0.2 — Safe checks pack ✅
- [x] TLS checks (expiry, not-yet-valid, self-signed, weak protocol/cipher, hostname mismatch)
- [x] HTTP security headers, directory listing, cookie flags, server version disclosure
- [x] Risky service flags (Telnet, FTP, exposed databases/admin panels) + SMBv1 and SMB signing negotiation checks
- [x] DNS/email posture (SPF, DKIM common selectors, DMARC via `--domain`; open recursion on responding hosts)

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
