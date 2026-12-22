# Architecture

## Design principles
1. **Report-first.** The finding/report format is the product; scanners feed it.
2. **Safe by default.** Checks must be non-exploitative and rate-limited.
3. **Evidence + confidence.** No finding without observed evidence and a confidence level.
4. **Plugin checks.** Each check is a small, independently testable module.
5. **Don't reinvent proven engines.** Orchestrate established tools (e.g. Nmap) where sensible; own the checks, enrichment, and reporting layer.

## Pipeline

```text
Scope file ──▶ Discovery ──▶ Port/Service scan ──▶ Checks (plugins)
                                                        │
Report ◀── Scoring ◀── Enrichment (CVE lookup) ◀────────┘
   │
   └──▶ History store (SQLite) ──▶ Diffs & remediation tracking
```

## Modules (planned)
- `scope` — parse and validate the authorized target list; refuse to run without one
- `discovery` — host discovery within scope
- `portscan` — TCP connect scan with concurrency/rate limits, banner grabbing
- `checks/` — one plugin per check (TLS, HTTP headers, risky services, DNS posture, …)
- `enrich` — CVE lookup (NVD/OSV), CVSS + exposure-based prioritization
- `report` — HTML/PDF/JSON/CSV generation
- `store` — SQLite scan history, diffs, remediation status

## Finding format
Every check returns structured findings. See [reporting.md](reporting.md) for the schema.

## Language
Python for the MVP (fast iteration, strong libraries). A Go rewrite/single-binary agent is a possible later step once the check catalog and report format stabilize.
