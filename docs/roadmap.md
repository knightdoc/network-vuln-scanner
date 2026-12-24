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

## v0.3 — Close the loop ✅
- [x] Every finding: why it matters, platform fix steps, effort, downtime risk, verify instruction
- [x] `netscan recheck` targeted re-test with hashed before/after proof record

## v0.4 — History & drift ✅
- [x] Opt-in local SQLite scan history (`--save-history`, `--db`)
- [x] Stable finding fingerprints; diffs: new / fixed / regressed / persistent with age
- [x] Drift events: new host, host gone quiet, new/closed ports, banner changes
- [x] `netscan history` and `netscan diff` commands; "What changed" report section

## v0.5 — CVE enrichment & desktop GUI
- [ ] Service/version → CVE mapping via NVD/OSV with KEV/EPSS-aware prioritization
- [ ] PySide6 desktop GUI (Linux-first): scope builder, profiles, live progress, findings/history browser

## v1.0 — Team-ready
- [ ] Scheduled scans and notifications
- [ ] Authenticated checks (credentials from a secret store)
- [ ] PDF reports, CSV/ticketing export
- [ ] Documentation site and release process
