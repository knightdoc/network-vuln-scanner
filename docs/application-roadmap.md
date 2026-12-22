# Application Roadmap: From CLI to Polished App

Yes — this can absolutely become a real application. The key design decision
that makes it viable is already in place: **the scanning engine is separate
from the interface.** The CLI is just the first front end. A desktop GUI, a
local web UI, and a Windows build can all drive the same engine and produce
the same reports.

## Target experience

- **CLI (like Nmap):** power users and automation. Enter targets, ports, and
  options; run; get a report. Scriptable, works over SSH, no display needed.
- **Desktop app (Linux-first):** end users and teams. Enter targets in a form,
  pick a scan profile, press Run, watch live progress, and browse findings in
  the same clean report style. Clear system integration: desktop entry/icon,
  native file dialogs, reports saved to a chosen folder, notifications when a
  scan finishes.
- **Windows version:** same app, packaged as an installer, once the Linux app
  is solid.

## Architecture

```text
                ┌──────────────┐
                │  CLI (netscan)│
                ├──────────────┤
   GUI app ────▶│ Scan engine  │────▶ HTML / JSON / PDF reports
                │ (Python core)│────▶ SQLite scan history
   Web UI ─────▶└──────────────┘
```

Rules that keep this clean:

1. The engine never prints or draws UI; it returns structured results
   (already true: `ScanResult` → JSON).
2. The engine reports progress through callbacks/events so a GUI can show a
   live progress bar and per-host results as they arrive.
3. Every interface enforces the same safety model: explicit scope +
   authorized-use confirmation before any scan runs.

## GUI technology options

| Option | Pros | Cons | Fit |
| --- | --- | --- | --- |
| **PySide6 (Qt for Python)** | Reuses the Python engine directly, native look, Linux + Windows from one codebase | Larger install size; Qt licensing to review for commercial use (LGPL is fine for open source) | **Best first GUI** — fastest path from today's code |
| **Tauri (Rust + web UI)** | Small, fast, polished modern UI, great Windows/Linux packaging | Engine would run as a bundled sidecar process; two languages to maintain | Best long-term polish |
| **Local web UI** | Report is already HTML; runs anywhere with a browser | Feels less like a native app; local server management | Good intermediate step / team dashboard |
| Electron | Familiar web stack | Heavy (100+ MB), high memory | Not recommended here |

**Recommendation:** build the first GUI with PySide6 to validate the
experience quickly, keep the engine UI-agnostic, and revisit Tauri if/when
packaging polish and size become priorities.

## Packaging plan

- **Linux:** `.deb` package (Parrot/Debian/Ubuntu) + AppImage for other distros.
  Installs `netscan` CLI, the GUI, a desktop entry, and an icon.
- **Windows:** PyInstaller build + installer (Inno Setup), signed if/when the
  project has a signing certificate.
- **Privileges:** today's TCP connect scans need **no root/admin**, which keeps
  installation simple and safe. If raw SYN scanning or OS fingerprinting is
  added later, Linux can grant narrow capabilities (`cap_net_raw`) to the
  binary instead of requiring full root; Windows would need admin + Npcap.
  That is a deliberate later decision, not a v1 requirement.

## Phased plan

1. **v0.2 — Safe-checks pack** (engine): deeper TLS, SMB detail, DNS/email
   posture, more HTTP checks. *Checks are the product; interfaces come after.*
2. **v0.3 — Engine API + CVE enrichment:** stable JSON schema, progress events,
   version→CVE matching with confidence labels.
3. **v0.4 — History:** SQLite scan storage, diffs (new/fixed/regressed),
   remediation tracking. This is what makes the GUI valuable day to day.
4. **v0.5 — Desktop GUI (Linux):** scope builder, scan profiles
   (Quick / Standard / Deep / Gentle), live progress, findings browser,
   report export, history view.
5. **v1.0 — Team-ready:** `.deb`/AppImage release, Windows installer,
   scheduled scans, notifications, PDF/CSV export, docs site.

## Why this is viable

- The hard part (safe scanning engine + professional reporting) already works
  and is tested on Parrot Linux.
- No privileged access is required, so distribution is simple.
- One engine, multiple interfaces — no rewrite needed to add the GUI.
- The differentiator is not raw scanning speed (Nmap wins there); it is
  **safe checks + evidence + plain-language remediation reports** that teams
  can act on. That is exactly what the current design optimizes for.
