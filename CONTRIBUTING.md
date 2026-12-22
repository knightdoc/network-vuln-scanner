# Contributing

Thanks for helping build this. A few ground rules keep the project useful and safe.

## Before you start
- Read [Safety and Authorized Use](docs/safety-and-authorized-use.md). All testing happens in your own lab or on systems you are authorized to test.
- Check the [roadmap](docs/roadmap.md) and open issues to see where help is most useful.

## Workflow
1. Fork the repo and create a feature branch (`feature/tls-expiry-check`).
2. Make your change with tests.
3. Update docs in the same pull request — especially `docs/check-catalog.md` for new checks.
4. Open a pull request describing what changed, how you tested it in your lab, and any safety considerations.

## Standards for new checks
- Safe and non-exploitative; rate-limit friendly
- Returns structured findings with evidence, confidence, and remediation
- Positive and negative tests included
- Catalog entry with severity rationale

## Reporting bugs
Open an issue with: what you ran, what you expected, what happened, and your environment (OS, Python version). Never include real scan data from networks you do not own, and redact sensitive details from any report you share.
