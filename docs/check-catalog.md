# Check Catalog

Each check lists: what it detects, default severity, and evidence collected.
All checks are safe/non-exploitative: ordinary connections, protocol
negotiation, and DNS lookups only.

| ID | Check | Severity | Evidence |
| --- | --- | --- | --- |
| NET-* | Risky exposed service (Telnet, FTP, databases, Docker API, RDP, VNC, Redis, etc.) | Varies | Open port + banner |
| TLS-001 | Expired / expiring certificate | High / Medium | Cert validity dates |
| TLS-002 | Self-signed certificate | Low | Issuer == subject |
| TLS-003 | Weak TLS protocol (≤1.1) | Medium | Negotiated protocol |
| TLS-004 | Certificate not yet valid | Medium | Cert validity dates |
| TLS-005 | Weak TLS cipher negotiated | Medium | Negotiated cipher |
| TLS-006 | Certificate hostname mismatch | Medium | Hostname vs SANs |
| SMB-001 | SMBv1 enabled | High | SMB dialect negotiation |
| SMB-002 | SMB signing not required | Medium | SMB2 negotiate security mode |
| HTTP-001 | Missing security headers | Low | Response headers |
| HTTP-002 | Directory listing enabled | Medium | Index/listing page |
| HTTP-003 | Cookies missing HttpOnly/SameSite | Low | Set-Cookie headers |
| HTTP-004 | Server version disclosed | Info | Server header |
| DNS-001 | No SPF record | Medium | DNS TXT lookup (`--domain`) |
| DNS-002 | SPF permissive / not enforcing | High / Low | SPF record |
| DNS-003 | No DMARC record | Medium | `_dmarc` TXT lookup |
| DNS-004 | DMARC monitor-only (p=none) | Low | DMARC record |
| DNS-005 | No DKIM at common selectors | Low (potential) | Selector TXT lookups |
| DNS-006 | DNS open recursion | Medium | Recursive query answered |
| CVE-001 | Service version matches known CVE | Varies | Planned v0.3: banner + NVD/OSV (confidence: potential) |

## Adding a check
1. Implement it in `src/network_vuln_scanner/checks/` (or a probe module).
2. Add a row to this catalog with severity rationale.
3. Add positive and negative tests using lab fixtures (see [development.md](development.md)).
4. Document remediation steps — a finding without a fix is not finished.
