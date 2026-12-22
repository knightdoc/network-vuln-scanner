"""Findings builder: turns observed services into evidence-backed findings.

Checks: risky exposed services; TLS expiry / weak protocol / weak cipher /
self-signed / hostname mismatch; HTTP security headers, directory listing,
cookie flags, server version disclosure; SMBv1 and SMB signing. DNS/email
posture lives in dns_checks.py. All checks are observational only.
"""

import re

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
    not_before_raw = tls.get("cert_not_before", "")
    if not_before_raw:
        try:
            not_before = datetime.strptime(not_before_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            if not_before > datetime.now(timezone.utc):
                return Finding(
                    id="TLS-004", title="TLS certificate not yet valid",
                    severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                    host=host_ip, port=port,
                    evidence=f"Certificate becomes valid {not_before.date().isoformat()}.",
                    remediation="Check the server clock and reissue the certificate with correct validity dates.",
                )
        except ValueError:
            pass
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


def _hostname_matches(hostname: str, sans: list[str]) -> bool:
    hostname = hostname.lower().rstrip(".")
    for san in sans:
        san = san.lower().rstrip(".")
        if san == hostname:
            return True
        if san.startswith("*.") and hostname.count(".") == san.count("."):
            if hostname.split(".", 1)[1] == san[2:]:
                return True
    return False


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

                cipher = tls.get("cipher", "")
                if cipher and re.search(r"RC4|DES|NULL|EXPORT|MD5|ADH|AECDH", cipher):
                    findings.append(Finding(
                        id="TLS-005", title="Weak TLS cipher negotiated",
                        severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"Negotiated cipher: {cipher} ({tls.get('tls_version', 'unknown version')}).",
                        remediation="Disable weak ciphers; offer only ECDHE+AESGCM/CHACHA20 suites (TLS 1.2+) or TLS 1.3.",
                    ))
                sans = tls.get("cert_sans") or []
                hostname = host.hostname
                if hostname and sans and not _hostname_matches(hostname, sans):
                    findings.append(Finding(
                        id="TLS-006", title="TLS certificate hostname mismatch",
                        severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"Hostname {hostname} is not covered by certificate SANs: {', '.join(sans)}.",
                        remediation="Reissue the certificate with SANs covering every hostname clients use.",
                    ))

            smb = port.details.get("smb")
            if smb:
                if smb.get("smb1"):
                    findings.append(Finding(
                        id="SMB-001", title="SMBv1 enabled", severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED, host=host.ip, port=port.port,
                        evidence="Server selected the SMBv1 dialect (NT LM 0.12) during negotiation.",
                        remediation="Disable SMBv1 everywhere; it is obsolete and was the EternalBlue vector. Require SMB 2.1+ (prefer 3.1.1).",
                    ))
                if smb.get("dialect") and not smb.get("signing_required"):
                    findings.append(Finding(
                        id="SMB-002", title="SMB signing not required",
                        severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"Negotiated {smb['dialect']} with signing "
                                 f"{'enabled but not required' if smb.get('signing_enabled') else 'disabled'}.",
                        remediation="Require SMB signing on servers and clients to prevent relay attacks.",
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
                if http.get("directory_listing"):
                    findings.append(Finding(
                        id="HTTP-002", title="Directory listing enabled",
                        severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"{http.get('status_line', 'HTTP response')} returned an index/listing page"
                                 + (f" (title: {http['title']})" if http.get("title") else "") + ".",
                        remediation="Disable autoindex/directory browsing; serve an index page or return 403.",
                    ))
                weak_cookies = []
                for cookie in http.get("cookies", []):
                    lowered = cookie.lower()
                    missing_flags = [flag for flag in ("secure", "httponly", "samesite")
                                     if flag not in lowered]
                    # Secure flag only applies over HTTPS; this probe is plain HTTP.
                    missing_flags = [f for f in missing_flags if f != "secure"]
                    if missing_flags:
                        weak_cookies.append(
                            cookie.split("=", 1)[0].strip() + " (missing " + ", ".join(missing_flags) + ")"
                        )
                if weak_cookies:
                    findings.append(Finding(
                        id="HTTP-003", title="Cookies missing security flags",
                        severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence="Set-Cookie without flags: " + "; ".join(weak_cookies),
                        remediation="Set HttpOnly and SameSite on session cookies (and Secure when served over HTTPS).",
                    ))
                server = http.get("server", "")
                if server and re.search(r"/\d", server):
                    findings.append(Finding(
                        id="HTTP-004", title="Server version disclosed",
                        severity=Severity.INFO, confidence=Confidence.CONFIRMED,
                        host=host.ip, port=port.port,
                        evidence=f"Server header: {server}",
                        remediation="Remove version numbers from the Server header to slow fingerprinting.",
                    ))

    findings.sort(key=lambda f: (f.severity.rank, f.host, f.port or 0, f.id))
    return findings
