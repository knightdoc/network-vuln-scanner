# Reporting

The report is the product. A scan that a team cannot act on has failed, however thorough it was.

## Report sections
1. **Executive summary** — overall risk score, counts by severity, top 5 issues, trend vs. previous scan
2. **Scope & methodology** — targets scanned, checks run, timing, limitations
3. **Findings** — grouped by severity, then host
4. **Asset inventory** — hosts, open ports, services
5. **Changes since last scan** — new, fixed, and regressed findings
6. **Appendix** — raw evidence references, tool version, check catalog version

## Finding schema

```json
{
  "id": "TLS-001",
  "title": "Expired TLS certificate",
  "severity": "high",
  "confidence": "confirmed",
  "host": "192.168.1.10",
  "port": 443,
  "evidence": "Certificate expired 2026-11-02 (issuer: Example CA)",
  "remediation": "Renew the certificate and automate renewal (e.g. ACME).",
  "references": ["https://..."],
  "status": "open",
  "first_seen": "2026-12-21",
  "last_seen": "2026-12-21"
}
```

- `confidence`: `confirmed` (directly observed) or `potential` (inferred, e.g. banner-to-CVE match)
- `status`: `open`, `fixed`, or `accepted-risk`

## Export formats
- HTML — primary human-readable report
- PDF — for sharing with leadership/auditors (v1.0)
- JSON — machine-readable, for ticketing/SIEM ingestion
- CSV — findings table for spreadsheets and trackers
