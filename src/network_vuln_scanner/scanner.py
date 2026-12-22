"""TCP connect scanner with banner, HTTP, and TLS detail collection.

Safe by design: ordinary TCP connections only, no exploitation, no
credential attempts, bounded concurrency and connection rate.
"""

import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from . import __version__
from .checks import build_findings
from .models import HostResult, PortResult, ScanResult
from .scope import Target
from .dns_checks import check_domain_posture, check_open_recursion
from .guidance import enrich_all
from .services import COMMON_PORTS, HTTP_PORTS, HTTPS_PORTS
from .smb_probe import probe_smb

_BANNER_LIMIT = 1024


def _clean_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " | ".join(lines)[:300]


def _http_probe(sock: socket.socket, host: str) -> dict:
    request = (
        f"GET / HTTP/1.0\r\nHost: {host}\r\n"
        "User-Agent: network-vuln-scanner\r\nConnection: close\r\n\r\n"
    )
    sock.sendall(request.encode())
    raw = b""
    while len(raw) < 65536:
        chunk = sock.recv(8192)
        if not chunk:
            break
        raw += chunk
    text = raw.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.splitlines()
    headers = {}
    cookies = []
    for line in lines[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
            if key.strip().lower() == "set-cookie":
                cookies.append(value.strip())
    title = ""
    lower = body.lower()
    if "<title>" in lower and "</title>" in lower:
        title = body[lower.index("<title>") + 7: lower.index("</title>")].strip()[:200]
    return {
        "status_line": lines[0] if lines else "",
        "server": headers.get("server", ""),
        "title": title,
        "headers": headers,
        "cookies": cookies,
        "directory_listing": "index of /" in lower or "<title>directory listing" in lower,
    }


def _tls_probe(ip: str, port: int, server_name: str, timeout: float) -> dict:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    details: dict = {}
    with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=server_name or ip) as tls:
            details["tls_version"] = tls.version() or ""
            cipher = tls.cipher()
            details["cipher"] = cipher[0] if cipher else ""
            der = tls.getpeercert(binary_form=True)
    if der:
        try:
            with tempfile.NamedTemporaryFile(suffix=".der", delete=True) as tmp:
                tmp.write(der)
                tmp.flush()
                cert = ssl._ssl._test_decode_cert(tmp.name)  # noqa: SLF001 - stdlib helper
            details["cert_subject"] = _name_to_str(cert.get("subject", ()))
            details["cert_issuer"] = _name_to_str(cert.get("issuer", ()))
            details["cert_not_before"] = cert.get("notBefore", "")
            details["cert_not_after"] = cert.get("notAfter", "")
            details["cert_sans"] = [
                value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"
            ]
        except Exception:
            pass  # certificate detail is best-effort enrichment
    return details


def _name_to_str(name: tuple) -> str:
    parts = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def scan_port(ip: str, port: int, timeout: float, hostname: str = "") -> PortResult:
    service = COMMON_PORTS.get(port, "unknown")
    started = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((ip, port))
        latency = round((time.monotonic() - started) * 1000, 1)
        if result != 0:
            state = "closed" if result in (111, 61, 10061) else "filtered"
            return PortResult(port=port, state=state, service=service, latency_ms=latency)

        details: dict = {}
        banner = ""
        try:
            if port in HTTP_PORTS:
                details["http"] = _http_probe(sock, hostname or ip)
                banner = details["http"].get("server", "")
            elif port in HTTPS_PORTS:
                details["tls"] = _tls_probe(ip, port, hostname, timeout)
                banner = details["tls"].get("cert_subject", "")
            elif port == 445:
                details["smb"] = probe_smb(ip, port, timeout)
                banner = details["smb"].get("dialect", "")
            else:
                sock.settimeout(min(timeout, 0.6))
                try:
                    banner = _clean_banner(sock.recv(_BANNER_LIMIT))
                except (socket.timeout, TimeoutError):
                    banner = ""
                if not banner:
                    # No passive banner: the service may be HTTP on an
                    # alternate port. A single GET is standard service
                    # detection and reveals status, headers, and title.
                    sock.settimeout(timeout)
                    http = _http_probe(sock, hostname or ip)
                    if http.get("status_line", "").startswith("HTTP/"):
                        details["http"] = http
                        banner = http.get("server", "")
        except Exception as exc:  # enrichment must never fail the scan
            details["probe_error"] = type(exc).__name__
        return PortResult(
            port=port, state="open", service=service, banner=banner,
            latency_ms=latency, details=details,
        )
    finally:
        sock.close()


def scan_targets(
    targets: list[Target],
    scope_entries: list[str],
    ports: list[int],
    timeout: float = 1.0,
    concurrency: int = 100,
    rate: float = 200.0,
    domains: list[str] | None = None,
    dns_server: str = "1.1.1.1",
) -> ScanResult:
    started_at = datetime.now(timezone.utc)
    hosts: dict[str, HostResult] = {}
    for target in targets:
        hostname = target.hostname
        if not hostname:
            try:
                hostname = socket.gethostbyaddr(target.ip)[0]
            except (socket.herror, socket.gaierror):
                hostname = ""
        hosts[target.ip] = HostResult(target=target.original, ip=target.ip, hostname=hostname)

    jobs = [(t.ip, t.hostname, port) for t in targets for port in ports]
    min_interval = 1.0 / rate if rate > 0 else 0
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {}
        last_submit = 0.0
        for ip, hostname, port in jobs:
            if min_interval:
                wait = last_submit + min_interval - time.monotonic()
                if wait > 0:
                    time.sleep(wait)
                last_submit = time.monotonic()
            futures[pool.submit(scan_port, ip, port, timeout, hostname)] = ip
        for future in as_completed(futures):
            ip = futures[future]
            try:
                hosts[ip].ports.append(future.result())
            except Exception:
                continue

    host_list = list(hosts.values())
    for host in host_list:
        host.ports.sort(key=lambda p: p.port)
        host.status = "up" if any(p.state in ("open", "closed") for p in host.ports) else "unknown"

    result = ScanResult(
        started_at=started_at.isoformat(),
        finished_at=datetime.now(timezone.utc).isoformat(),
        scope=scope_entries,
        ports_scanned=ports,
        hosts=host_list,
        tool_version=__version__,
    )
    result.findings = build_findings(result)
    # DNS open-recursion check against hosts that responded (UDP/53).
    for host in host_list:
        if host.status == "up":
            finding = check_open_recursion(host.ip, timeout=max(timeout, 1.5))
            if finding:
                result.findings.append(finding)
    # Email posture for domains the user explicitly named.
    for domain in domains or []:
        result.findings.extend(check_domain_posture(domain, server=dns_server))
        if domain not in result.scope:
            result.scope.append(f"domain:{domain}")
    enrich_all(result.findings)
    result.findings.sort(key=lambda f: (f.severity.rank, f.host, f.port or 0, f.id))
    return result
