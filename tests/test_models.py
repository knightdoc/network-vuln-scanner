from network_vuln_scanner.models import Confidence, Finding, Severity


def test_finding_to_dict():
    finding = Finding(
        id="TLS-001",
        title="Expired TLS certificate",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        host="192.168.1.10",
        port=443,
        evidence="Certificate expired 2026-11-02",
        remediation="Renew the certificate and automate renewal.",
    )
    data = finding.to_dict()
    assert data["severity"] == "high"
    assert data["confidence"] == "confirmed"
    assert data["status"] == "open"
