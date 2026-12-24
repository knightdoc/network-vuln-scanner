"""Report generation: detailed, organized, professional — but simple to read.

The HTML report is a single self-contained file (inline CSS, no external
assets) so it can be emailed or archived as-is.
"""

import html
import json

from .models import ScanResult, Severity

_SEVERITY_COLORS = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}

_CSS = """
:root{color-scheme:light}
*{box-sizing:border-box}
body{font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
 margin:0;background:#f1f5f9;color:#0f172a;line-height:1.5}
.wrap{max-width:1024px;margin:0 auto;padding:32px 20px 64px}
header{background:#0f172a;color:#f8fafc;border-radius:12px;padding:28px 32px}
header h1{margin:0 0 6px;font-size:26px}
header p{margin:2px 0;color:#cbd5e1;font-size:14px}
section{background:#fff;border:1px solid #e2e8f0;border-radius:12px;
 padding:24px 28px;margin-top:20px}
h2{margin:0 0 14px;font-size:19px;border-bottom:2px solid #e2e8f0;padding-bottom:8px}
h3{margin:18px 0 8px;font-size:16px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:14px;text-align:center}
.card .num{font-size:28px;font-weight:700}
.card .label{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:#64748b}
table{width:100%;border-collapse:collapse;font-size:14px;margin:8px 0}
th{text-align:left;background:#f1f5f9;padding:8px 10px;border-bottom:2px solid #e2e8f0}
td{padding:8px 10px;border-bottom:1px solid #e2e8f0;vertical-align:top}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;color:#fff;
 font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.03em}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;word-break:break-word}
.muted{color:#64748b;font-size:13px}
.finding{border-left:4px solid #e2e8f0;padding:10px 14px;margin:12px 0;background:#f8fafc;border-radius:0 8px 8px 0}
.finding h3{margin:0 0 4px}
ol li,ul li{margin:4px 0}
footer{color:#64748b;font-size:12px;text-align:center;margin-top:28px}
@media print{body{background:#fff}section{border:none}}
"""


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def _badge(severity: str) -> str:
    color = _SEVERITY_COLORS.get(severity, "#64748b")
    return f'<span class="badge" style="background:{color}">{_esc(severity)}</span>'



def _changes_html(scan: ScanResult) -> str:
    changes = scan.changes
    if not changes:
        return ""
    def items(entries, label):
        if not entries:
            return ""
        rows = "".join(
            f"<li>{_badge(e.get('severity') or 'info')} <strong>{_esc(e.get('title', ''))}</strong> "
            f"<span class='mono'>{_esc(e.get('host', ''))}"
            f"{':' + str(e['port']) if e.get('port') else ''}</span>"
            f"{' · open ' + str(e['age_days']) + ' day(s)' if e.get('age_days') is not None else ''}</li>"
            for e in entries
        )
        return f"<h3>{label} ({len(entries)})</h3><ul>{rows}</ul>"
    drift = changes.get("drift", {})
    drift_bits = []
    if drift.get("new_hosts"):
        drift_bits.append("New host(s): " + ", ".join(drift["new_hosts"]))
    if drift.get("hosts_gone_quiet"):
        drift_bits.append("Host(s) gone quiet: " + ", ".join(drift["hosts_gone_quiet"]))
    if drift.get("new_open_ports"):
        drift_bits.append("New open port(s): " + ", ".join(
            f"{d['host']}:{d['port']}/{d.get('service', '')}" for d in drift["new_open_ports"]))
    if drift.get("closed_ports"):
        drift_bits.append("Closed port(s): " + ", ".join(
            f"{d['host']}:{d['port']}" for d in drift["closed_ports"]))
    if drift.get("banner_changes"):
        drift_bits.append("Banner change(s): " + ", ".join(
            f"{d['host']}:{d['port']}" for d in drift["banner_changes"]))
    drift_html = ""
    if drift_bits:
        drift_html = "<h3>Network drift</h3><ul>" + "".join(
            f"<li class='mono'>{_esc(bit)}</li>" for bit in drift_bits) + "</ul>"
    body = (
        items(changes.get("new", []), "New findings")
        + items(changes.get("regressed", []), "Regressed findings (were fixed, back again)")
        + items(changes.get("fixed", []), "Fixed since last scan")
        + items(changes.get("persistent", []), "Still open")
        + drift_html
    )
    if not body:
        body = "<p>Nothing changed since the previous saved scan.</p>"
    return (
        "<section><h2>What Changed Since Last Scan</h2>"
        f"<p class='muted'>Compared with scan #{_esc(changes.get('from_scan'))} "
        f"({_esc(changes.get('from_started_at', ''))}).</p>{body}</section>"
    )

def render_html(scan: ScanResult) -> str:
    summary = scan.summary()
    counts = summary["findings_by_severity"]

    cards = "".join(
        f'<div class="card"><div class="num">{value}</div>'
        f'<div class="label">{label}</div></div>'
        for value, label in [
            (summary["hosts_in_scope"], "Hosts in scope"),
            (summary["hosts_responding"], "Hosts responding"),
            (summary["open_ports"], "Open ports"),
            (summary["findings_total"], "Findings"),
        ]
    )
    severity_cards = "".join(
        f'<div class="card"><div class="num" style="color:{_SEVERITY_COLORS[s.value]}">'
        f'{counts[s.value]}</div><div class="label">{s.value}</div></div>'
        for s in Severity
    )

    if scan.findings:
        findings_html = ""
        for f in scan.findings:
            location = f.host + (f":{f.port}" if f.port else "")
            findings_html += f"""
            <div class="finding" style="border-left-color:{_SEVERITY_COLORS[f.severity.value]}">
              <h3>{_badge(f.severity.value)} {_esc(f.title)}
                  <span class="muted">({_esc(f.id)} · {_esc(location)} · {_esc(f.confidence.value)})</span></h3>
              <p><strong>Evidence:</strong> <span class="mono">{_esc(f.evidence)}</span></p>
              {f'<p><strong>Why it matters:</strong> {_esc(f.why_it_matters)}</p>' if f.why_it_matters else ''}
              <p><strong>How to fix:</strong> {_esc(f.remediation)}</p>
              {('<ol>' + ''.join(f'<li class="mono">{_esc(step)}</li>' for step in f.fix_steps) + '</ol>') if f.fix_steps else ''}
              {f'<p class="muted">Effort: {_esc(f.effort)} · Downtime risk: {_esc(f.downtime_risk)}</p>' if f.effort else ''}
              {f'<p><strong>Verify the fix:</strong> <span class="mono">{_esc(f.verify)}</span></p>' if f.verify else ''}
            </div>"""
        top = scan.findings[:5]
        priorities = "<ol>" + "".join(
            f"<li>{_badge(f.severity.value)} <strong>{_esc(f.title)}</strong> on "
            f"<span class='mono'>{_esc(f.host)}{':' + str(f.port) if f.port else ''}</span> — "
            f"{_esc(f.remediation)}</li>"
            for f in top
        ) + "</ol>"
    else:
        findings_html = "<p>No findings. No risky services or checked misconfigurations were observed in scope.</p>"
        priorities = "<p>Nothing urgent. Keep scanning regularly so new exposures are caught early.</p>"

    hosts_html = ""
    for host in scan.hosts:
        title = host.ip + (f" ({host.hostname})" if host.hostname else "")
        if host.open_ports:
            rows = ""
            for p in host.open_ports:
                detail_bits = []
                http = p.details.get("http") or {}
                if http.get("title"):
                    detail_bits.append(f"Title: {http['title']}")
                if http.get("status_line"):
                    detail_bits.append(http["status_line"])
                tls = p.details.get("tls") or {}
                if tls.get("tls_version"):
                    detail_bits.append(
                        f"{tls['tls_version']} · {tls.get('cipher', '')} · "
                        f"cert expires {tls.get('cert_not_after', 'unknown')}"
                    )
                rows += (
                    f"<tr><td class='mono'>{p.port}/tcp</td><td>{_esc(p.service)}</td>"
                    f"<td class='mono'>{_esc(p.banner or '—')}</td>"
                    f"<td>{_esc(' · '.join(detail_bits) or '—')}</td></tr>"
                )
            table = (
                "<table><tr><th>Port</th><th>Service</th><th>Banner</th>"
                f"<th>Detail</th></tr>{rows}</table>"
            )
        else:
            table = '<p class="muted">No open ports found among those scanned.</p>'
        hosts_html += (
            f"<h3>{_esc(title)} <span class='muted'>— status: {_esc(host.status)}, "
            f"target: {_esc(host.target)}</span></h3>{table}"
        )

    scope_list = "".join(f"<li class='mono'>{_esc(entry)}</li>" for entry in scan.scope)
    ports_text = ", ".join(str(p) for p in scan.ports_scanned)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Scan Report — {_esc(scan.started_at[:10])}</title>
<style>{_CSS}</style></head><body><div class="wrap">
<header>
  <h1>Network Scan Report</h1>
  <p>Generated by network-vuln-scanner v{_esc(scan.tool_version)} · Authorized testing only</p>
  <p>Scan started {_esc(scan.started_at)} · finished {_esc(scan.finished_at)} (UTC)</p>
</header>

<section><h2>Executive Summary</h2>
  <div class="cards">{cards}</div>
  <h3>Findings by severity</h3>
  <div class="cards">{severity_cards}</div>
  <h3>Fix these first</h3>
  {priorities}
</section>

{_changes_html(scan)}

<section><h2>Findings</h2>{findings_html}</section>

<section><h2>Host Inventory</h2>{hosts_html}</section>

<section><h2>Scope &amp; Methodology</h2>
  <p><strong>Authorized scope:</strong></p><ul>{scope_list}</ul>
  <p><strong>Ports scanned ({len(scan.ports_scanned)}):</strong>
     <span class="mono">{_esc(ports_text)}</span></p>
  <p><strong>Method:</strong> TCP connect scan with service banner collection,
     HTTP response/header inspection, and TLS certificate/protocol inspection.
     Checks are observational only — no exploitation and no credential attempts.</p>
  <p class="muted"><strong>Limitations:</strong> Only the listed ports were checked.
     A service that did not respond may be filtered rather than absent.
     Version-based vulnerability matching and authenticated checks are planned
     for later releases; absence of a finding is not proof a host is secure.</p>
</section>

<footer>network-vuln-scanner · Treat this report as sensitive security information.</footer>
</div></body></html>
"""


def write_html_report(scan: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(render_html(scan))


def write_json_report(scan: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(scan.to_dict(), handle, indent=2)
        handle.write("\n")
