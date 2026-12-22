"""Minimal DNS client and email-posture checks (SPF / DMARC / DKIM).

Standard library only. Queries are ordinary DNS lookups against a resolver
the user chooses (default 1.1.1.1) for domains the user names with
``--domain``, plus an open-recursion check against in-scope hosts that
responded to the TCP scan. No zone transfers, no brute-forcing.
"""

import random
import socket
import struct

from .models import Confidence, Finding, Severity

_TYPE_TXT = 16
_TYPE_MX = 15
_TYPE_A = 1
_CLASS_IN = 1
_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim")


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = offset
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(labels), (end if jumped else offset)


def build_query(name: str, qtype: int, txid: int | None = None) -> bytes:
    txid = random.randint(0, 65535) if txid is None else txid
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD set
    return header + _encode_name(name) + struct.pack(">HH", qtype, _CLASS_IN)


def parse_response(data: bytes) -> dict:
    """Parse a DNS response into flags and TXT/MX/A answer records."""
    if len(data) < 12:
        return {"answers": [], "recursion_available": False, "rcode": -1}
    _txid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    offset = 12
    for _ in range(qdcount):
        _name, offset = _decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        _name, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        value = ""
        if rtype == _TYPE_TXT:
            parts, pos = [], 0
            while pos < len(rdata):
                length = rdata[pos]
                parts.append(rdata[pos + 1:pos + 1 + length].decode("utf-8", errors="replace"))
                pos += 1 + length
            value = "".join(parts)
        elif rtype == _TYPE_MX and len(rdata) > 2:
            preference = struct.unpack(">H", rdata[:2])[0]
            exchange, _ = _decode_name(data, offset + 2)
            value = f"{preference} {exchange}"
        elif rtype == _TYPE_A and len(rdata) == 4:
            value = socket.inet_ntoa(rdata)
        if value:
            answers.append({"type": rtype, "value": value})
        offset += rdlength
    return {
        "answers": answers,
        "recursion_available": bool(flags & 0x0080),
        "rcode": flags & 0x000F,
    }


def dns_query(name: str, qtype: int, server: str, timeout: float = 3.0) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_query(name, qtype), (server, 53))
        data, _addr = sock.recvfrom(4096)
        return parse_response(data)
    except (socket.timeout, TimeoutError, OSError):
        return {"answers": [], "recursion_available": False, "rcode": -1}
    finally:
        sock.close()


def _txt_records(name: str, server: str, timeout: float) -> list[str]:
    result = dns_query(name, _TYPE_TXT, server, timeout)
    return [a["value"] for a in result["answers"] if a["type"] == _TYPE_TXT]


def check_domain_posture(domain: str, server: str = "1.1.1.1", timeout: float = 3.0) -> list[Finding]:
    """SPF / DMARC / DKIM posture for a domain the user owns or may test."""
    findings: list[Finding] = []
    txt = _txt_records(domain, server, timeout)
    spf = next((r for r in txt if r.lower().startswith("v=spf1")), "")
    if not spf:
        findings.append(Finding(
            id="DNS-001", title="No SPF record", severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED, host=domain,
            evidence=f"No v=spf1 TXT record found for {domain} (resolver {server}).",
            remediation="Publish an SPF record listing authorized senders, ending in -all.",
        ))
    elif "+all" in spf:
        findings.append(Finding(
            id="DNS-002", title="SPF record allows any sender (+all)", severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED, host=domain,
            evidence=f"SPF record: {spf}",
            remediation="Replace +all with -all and list only legitimate sending services.",
        ))
    elif "~all" in spf or "?all" in spf:
        findings.append(Finding(
            id="DNS-002", title="SPF record is not enforcing (~all/?all)", severity=Severity.LOW,
            confidence=Confidence.CONFIRMED, host=domain,
            evidence=f"SPF record: {spf}",
            remediation="Once legitimate senders are listed, tighten SPF to -all.",
        ))

    dmarc_records = _txt_records(f"_dmarc.{domain}", server, timeout)
    dmarc = next((r for r in dmarc_records if r.lower().startswith("v=dmarc1")), "")
    if not dmarc:
        findings.append(Finding(
            id="DNS-003", title="No DMARC record", severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED, host=domain,
            evidence=f"No v=DMARC1 TXT record at _dmarc.{domain}.",
            remediation="Publish a DMARC record, start with p=none and reporting, then move to quarantine/reject.",
        ))
    elif "p=none" in dmarc.replace(" ", "").lower():
        findings.append(Finding(
            id="DNS-004", title="DMARC policy is monitor-only (p=none)", severity=Severity.LOW,
            confidence=Confidence.CONFIRMED, host=domain,
            evidence=f"DMARC record: {dmarc}",
            remediation="After reviewing aggregate reports, move DMARC to p=quarantine, then p=reject.",
        ))

    dkim_found = []
    for selector in _DKIM_SELECTORS:
        records = _txt_records(f"{selector}._domainkey.{domain}", server, timeout)
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in records):
            dkim_found.append(selector)
    if not dkim_found:
        findings.append(Finding(
            id="DNS-005", title="No DKIM record found at common selectors",
            severity=Severity.LOW, confidence=Confidence.POTENTIAL, host=domain,
            evidence="Checked selectors: " + ", ".join(_DKIM_SELECTORS)
                     + ". A custom selector would not be seen by this check.",
            remediation="Enable DKIM signing with your mail provider and publish the selector record.",
        ))
    return findings


def check_open_recursion(host_ip: str, timeout: float = 2.0) -> Finding | None:
    """Ask an in-scope host to resolve an external name; flag if it recurses."""
    result = dns_query("example.com", _TYPE_A, host_ip, timeout)
    if result["recursion_available"] and result["answers"]:
        return Finding(
            id="DNS-006", title="DNS open recursion", severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED, host=host_ip, port=53,
            evidence=f"{host_ip} answered a recursive query for example.com "
                     f"({result['answers'][0]['value']}).",
            remediation="Restrict recursion to trusted internal clients; open resolvers are abused for DNS amplification.",
        )
    return None
