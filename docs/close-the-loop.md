# Close the Loop: What We're Building and Why

Most scanners stop at *finding* problems. Teams then drown in long reports,
argue about priority, fix things without knowing if the fix worked, and
rediscover the same issues next quarter. This product is built around the
full loop instead:

```text
Find ──▶ Explain ──▶ Fix ──▶ Recheck ──▶ Prove ──▶ (drift watch keeps it fixed)
```

## The five stages

### 1. Find
Safe, authorized scanning (scope file + `--authorized`), observational
checks only, evidence attached to every finding, confidence labeled honestly.

### 2. Explain
Every finding answers, in plain English:
- What was observed (evidence)
- Why it matters / how an attacker would use it
- How serious it is *here*, not just a generic CVSS number

### 3. Fix
Platform-specific, copy-paste fix steps (Apache vs. nginx vs. IIS, Linux vs.
Windows GPO), with effort and downtime-risk estimates so a change window can
be planned without guesswork.

### 4. Recheck
One targeted re-test of a single finding — seconds, not a full rescan:

```bash
netscan recheck --report report.json --finding HTTP-002 \
    --host 192.168.1.50 --authorized
```

Exit code `0` = fixed, `1` = still present (script/CI friendly).

### 5. Prove
A proof record (`netscan-proof.json`) with before/after evidence,
timestamps, verdict, and a SHA-256 hash — attachable to a ticket, an audit,
or a client report. "We fixed it" becomes "here is the evidence, verified
at this time, by this tool version."

## Why this wins for small teams

- **No security specialist required.** Plain-English impact and exact fix
  steps mean a generalist admin can remediate confidently.
- **No cloud upload.** Network maps and weaknesses stay on your machine —
  critical when the report itself is sensitive.
- **Fast verification.** Rechecking one finding takes seconds, so fixes get
  verified the same day instead of at the next quarterly scan.
- **Affordable scope.** Linux-first, runs on modest hardware, no per-asset
  enterprise licensing to get started.

## Why this also works for enterprise

- **Audit evidence.** Timestamped, hashed before/after proof per finding
  maps directly to compliance evidence requests (PCI DSS, ISO 27001, SOC 2
  vulnerability-management controls).
- **Ticket-ready workflow.** Findings carry owner-ready fix steps, effort,
  and a verification command — they drop into Jira/ServiceNow/GitHub issues
  with acceptance criteria built in.
- **Measurable program.** With history (planned), leadership gets mean time
  to remediate, reopened-finding rate, and SLA compliance by severity —
  not just finding counts.
- **Safe at scale.** Scope guardrails, rate limits, fragility profiles, and
  an authorization audit log make scanning defensible across business units.
- **Automation friendly.** JSON everywhere, exit codes, and (planned) CI
  gates so new critical findings fail a pipeline before production.

## Worked example

1. Scan finds **HTTP-002 Directory listing** on a file server.
2. Report explains the exposure and gives the exact `autoindex off;` /
   `Options -Indexes` fix for the detected server, effort: low, downtime: none.
3. Admin applies the fix during the day — no change window needed.
4. `netscan recheck` re-tests only that host/port: **Verdict: FIXED**.
5. Proof JSON is attached to the ticket and closed with evidence.

Total elapsed: minutes. With a traditional scanner, the same item often
waits for the next full scan cycle to be confirmed — if it is confirmed at all.

## Roadmap for the loop

- ✅ v0.3 — Guidance on every finding (why/fix/effort/downtime/verify) +
  `netscan recheck` with hashed proof records
- ✅ v0.4 — Scan history (SQLite), diffs, drift events, regressed-finding
  detection, persistent-finding age
- v0.5 — Desktop GUI: fix-it workflow with one-click recheck and proof export
- v1.0 — Ticketing integrations, scheduled scans, policy packs, CI gates
