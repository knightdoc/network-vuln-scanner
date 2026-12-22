"""Findings builder: turns observed services into evidence-backed findings.

v0.1 checks: risky exposed services, TLS certificate expiry / weak protocol,
and missing HTTP security headers. All checks are observational only.
"""

from datetime import datetime, timezone

from ..models import Confidence, Finding, ScanResult, Severity
from ..services import RISKY_SERVICES

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options / frame-ancestors",
    "content-security-policy": "Content-Security-Policy",
}


def _cert_expiry_finding(host_ip: str, port: int, tls: dict) -> Finding | None:
    not_after = tls.get("cert_not_after", "")
    if not not_after:
        return None
    try:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None
    days = (expiry - datetime.now(timezone.utc)).days
    if days < 0:
        return Finding(
            id="TLS-001", title="Expired TLS certificate", severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED, host=host_ip, port=port,
            evidence=f"Certificate expired {expiry.date().isoformat()} "
                     f"({abs(days)} days ago); subject: {tls.get('cert_subject', 'unknown')}",
            remediation="Renew the certificate immediately and automate renewal (e.g. ACME/Let's Encrypt).",
        )
    if days <= 30:
        return Finding(
            id="TLS-001", title="TLS certificate expiring soon", severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED, host=host_ip, port=port,
            evidence=f"Certificate expires {expiry.date().isoformat()} ({days} days from scan).",
            remediation="Renew the certificate and automate renewal so expiry cannot recur silently.",
        )
    return None


def build_findings(scan: ScanResult) -> list[Finding]:
    findings: list[Finding] = []
    for host in scan.hosts:
        for port in host.open_ports:
            if port.port in RISKY_SERVICES:
                fid, title, severity, remediation = RISKY_SERVICES[port.port]
                evidence = f"Port {port.port}/tcp open ({port.service})"
                if port.banner:
                    evidence += f"; banner: {port.banner}"
                findings.append(Finding(
                    id=fid, title=title, severity=severity,
                    confidence=Confidence.CONFIRMED, host=host.ip, port=port.port,
                    evidence=evidence, remediation=remediation,
                ))

            tls = port.details.get("tls")
            if tls:
                expiry_finding = _cert_expiry_finding(host.ip, port.port, tls)
                if expiry_finding:
                    findings.append(expiry_finding)
                version = tls.get("tls_version", "")
                if version in ("SSLv3", "TLSv1", "TLSv1.1"):
                    findings.append(Finding(
                        id="TLS-003", title="Weak TLS protocol negotiated",
                        severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"Server negotiated {version} with cipher {tls.get('cipher', 'unknown')}.",
                        remediation="Disable TLS 1.1 and below; require TLS 1.2+ (prefer 1.3).",
                    ))
                if tls.get("cert_subject") and tls.get("cert_subject") == tls.get("cert_issuer"):
                    findings.append(Finding(
                        id="TLS-002", title="Self-signed TLS certificate",
                        severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"Issuer equals subject: {tls['cert_subject']}",
                        remediation="Use a certificate from a trusted CA (internal PKI or ACME) so clients can verify identity.",
                    ))

            http = port.details.get("http")
            if http:
                headers = http.get("headers", {})
                missing = [
                    label for key, label in SECURITY_HEADERS.items()
                    if key not in headers
                    and not (key == "x-frame-options"
                             and "frame-ancestors" in headers.get("content-security-policy", ""))
                ]
                # HSTS only applies over HTTPS; skip it for plain HTTP findings.
                missing = [m for m in missing if m != "HSTS"]
                if missing:
                    findings.append(Finding(
                        id="HTTP-001", title="Missing HTTP security headers",
                        severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"{http.get('status_line', 'HTTP response')} missing: "
                                 + ", ".join(missing),
                        remediation="Add the missing security headers in the web server or application configuration.",
                    ))

    findings.sort(key=lambda f: (f.severity.rank, f.host, f.port or 0, f.id))
    return findings
