"""v0.2 checks: HTTP extras, TLS extras, SMB probe parsing, DNS posture."""

import struct

from network_vuln_scanner import dns_checks
from network_vuln_scanner.checks import build_findings
from network_vuln_scanner.dns_checks import build_query, parse_response
from network_vuln_scanner.models import HostResult, PortResult, ScanResult
from network_vuln_scanner.smb_probe import (
    build_smb1_negotiate,
    build_smb2_negotiate,
    parse_smb1_response,
    parse_smb2_response,
)


def _scan_with(port: PortResult, hostname: str = "") -> ScanResult:
    host = HostResult(target="10.0.0.5", ip="10.0.0.5", hostname=hostname, status="up")
    host.ports.append(port)
    return ScanResult(
        started_at="", finished_at="", scope=["10.0.0.5"],
        ports_scanned=[port.port], hosts=[host],
    )


def test_http_directory_listing_cookie_and_server_disclosure():
    port = PortResult(port=8080, state="open", service="http-alt", details={"http": {
        "status_line": "HTTP/1.1 200 OK", "server": "Apache/2.4.49 (Unix)",
        "title": "Index of /", "headers": {}, "cookies": ["session=abc; Path=/"],
        "directory_listing": True,
    }})
    ids = {f.id for f in build_findings(_scan_with(port))}
    assert {"HTTP-001", "HTTP-002", "HTTP-003", "HTTP-004"} <= ids


def test_tls_weak_cipher_and_hostname_mismatch():
    port = PortResult(port=443, state="open", service="https", details={"tls": {
        "tls_version": "TLSv1.2", "cipher": "DES-CBC3-SHA",
        "cert_subject": "CN=other.example", "cert_issuer": "CN=Test CA",
        "cert_not_before": "Jan 01 00:00:00 2020 GMT",
        "cert_not_after": "Jan 01 00:00:00 2099 GMT",
        "cert_sans": ["other.example"],
    }})
    ids = {f.id for f in build_findings(_scan_with(port, hostname="lab.example"))}
    assert {"TLS-005", "TLS-006"} <= ids


def test_smb_parsers():
    assert build_smb1_negotiate()[4:8] == b"\xffSMB"
    assert build_smb2_negotiate()[4:8] == b"\xfeSMB"
    # SMB1 response selecting dialect index 0 (NT LM 0.12)
    payload = b"\xffSMB" + b"\x00" * 28 + bytes([17]) + struct.pack("<H", 0) + b"\x00" * 30
    framed = b"\x00" + len(payload).to_bytes(3, "big") + payload
    assert parse_smb1_response(framed)["smb1"] is True
    # SMB2 response: dialect 3.1.1, signing enabled but not required
    header = b"\xfeSMB" + b"\x00" * 60
    body = struct.pack("<HHH", 65, 0x0001, 0x0311) + b"\x00" * 58
    payload2 = header + body
    framed2 = b"\x00" + len(payload2).to_bytes(3, "big") + payload2
    parsed = parse_smb2_response(framed2)
    assert parsed["dialect"] == "SMB 3.1.1"
    assert parsed["signing_enabled"] is True
    assert parsed["signing_required"] is False


def test_smb_findings():
    port = PortResult(port=445, state="open", service="microsoft-ds", details={"smb": {
        "smb1": True, "dialect": "SMB 3.1.1",
        "signing_enabled": True, "signing_required": False,
    }})
    ids = {f.id for f in build_findings(_scan_with(port))}
    assert {"SMB-001", "SMB-002"} <= ids


def _dns_txt_response(name: str, value: str) -> bytes:
    query = build_query(name, 16, txid=0x1234)
    question = query[12:]
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    encoded = value.encode()
    rdata = bytes([len(encoded)]) + encoded
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata
    return header + question + answer


def test_dns_parse_txt():
    parsed = parse_response(_dns_txt_response("example.com", "v=spf1 -all"))
    assert parsed["answers"][0]["value"] == "v=spf1 -all"
    assert parsed["recursion_available"] is True


def test_domain_posture_flags_missing_records(monkeypatch):
    monkeypatch.setattr(dns_checks, "_txt_records", lambda name, server, timeout: [])
    ids = {f.id for f in dns_checks.check_domain_posture("example.com")}
    assert {"DNS-001", "DNS-003", "DNS-005"} <= ids


def test_domain_posture_flags_permissive_spf_and_monitor_dmarc(monkeypatch):
    records = {
        "example.com": ["v=spf1 +all"],
        "_dmarc.example.com": ["v=DMARC1; p=none;"],
        "default._domainkey.example.com": ["v=DKIM1; p=abc"],
    }
    monkeypatch.setattr(
        dns_checks, "_txt_records",
        lambda name, server, timeout: records.get(name, []),
    )
    ids = {f.id for f in dns_checks.check_domain_posture("example.com")}
    assert ids == {"DNS-002", "DNS-004"}
