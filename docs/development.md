# Development

## Setup (planned for v0.1)
```bash
git clone <repo-url>
cd network-vuln-scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Repository layout
```text
.
├── README.md               # Project overview (start here)
├── PROJECT_BRIEF.md        # Vision and open decisions
├── CONTRIBUTING.md
├── SECURITY.md
├── docs/                   # Architecture, checks, reporting, roadmap, safety
├── examples/               # Example scope files and sample reports
├── src/network_vuln_scanner/
│   ├── __main__.py         # CLI entry point
│   ├── models.py           # Finding and related data models
│   └── checks/             # One plugin module per check
└── tests/
```

## Lab test targets
- A deliberately misconfigured local target (old TLS, Telnet open, missing HTTP headers) so every check has a positive and negative test.
- Intentionally vulnerable VMs (DVWA, Juice Shop, Metasploitable) on an isolated lab segment only.

## Conventions
- Every check ships with tests and a catalog entry in `docs/check-catalog.md`.
- Findings always include evidence, confidence, and remediation.
- No secrets in git — use environment variables or a secret store.
