# Check Catalog

Each check lists: what it detects, default severity, evidence collected, and remediation guidance shown in reports. All checks are safe/non-exploitative.

| ID | Check | Severity | Evidence |
| --- | --- | --- | --- |
| NET-001 | Telnet service exposed | High | Open port 23 + banner |
| NET-002 | FTP service exposed | Medium | Open port 21 + banner |
| NET-003 | SMBv1 enabled | High | SMB dialect negotiation |
| NET-004 | Unauthenticated database exposed | Critical | DB port reachable without auth |
| NET-005 | Exposed admin panel | Medium | HTTP title/path fingerprint |
| TLS-001 | Expired certificate | High | Cert validity dates |
| TLS-002 | Self-signed certificate | Low | Issuer == subject |
| TLS-003 | Weak TLS protocol (≤1.1) | Medium | Protocol negotiation |
| TLS-004 | Weak cipher suites | Medium | Cipher enumeration |
| HTTP-001 | Missing security headers | Low–Medium | Response headers |
| HTTP-002 | Directory listing enabled | Medium | Response body pattern |
| DNS-001 | Missing SPF record | Medium | DNS TXT lookup |
| DNS-002 | Missing/weak DMARC | Medium | DNS TXT lookup |
| DNS-003 | Open DNS recursion | High | Recursive query response |
| CVE-001 | Service version matches known CVE | Varies | Banner + NVD/OSV match (confidence: potential) |

## Adding a check
1. Create `src/network_vuln_scanner/checks/<name>.py` implementing the check interface.
2. Add a row to this catalog with severity rationale.
3. Add positive and negative tests using lab fixtures (see [development.md](development.md)).
4. Document remediation steps — a finding without a fix is not finished.
