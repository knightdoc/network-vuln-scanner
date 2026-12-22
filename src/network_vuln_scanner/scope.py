"""Scope parsing: the explicit list of targets the user is authorized to scan.

Supported lines (one per line, '#' starts a comment):
    192.168.1.10            single IPv4 address
    192.168.1.0/24          CIDR range
    192.168.1.10-20         last-octet range
    lab-server.local        hostname (resolved at scan time)
"""

import ipaddress
import socket
from dataclasses import dataclass


@dataclass
class Target:
    original: str
    ip: str
    hostname: str = ""


def _expand(entry: str, max_hosts: int) -> list[Target]:
    entry = entry.strip()
    # CIDR
    if "/" in entry:
        network = ipaddress.ip_network(entry, strict=False)
        hosts = list(network.hosts()) or [network.network_address]
        if len(hosts) > max_hosts:
            raise ValueError(
                f"Scope entry {entry} expands to {len(hosts)} hosts, over the "
                f"limit of {max_hosts}. Split the scope or raise --max-hosts deliberately."
            )
        return [Target(original=entry, ip=str(ip)) for ip in hosts]
    # Last-octet range, e.g. 192.168.1.10-20
    if "-" in entry and entry.replace(".", "").replace("-", "").isdigit():
        base, _, end = entry.rpartition("-")
        start_ip = ipaddress.ip_address(base)
        start = int(str(start_ip).rsplit(".", 1)[1])
        prefix = str(start_ip).rsplit(".", 1)[0]
        if not end.isdigit() or not (start <= int(end) <= 255):
            raise ValueError(f"Invalid range in scope: {entry}")
        return [
            Target(original=entry, ip=f"{prefix}.{i}")
            for i in range(start, int(end) + 1)
        ]
    # Single IP
    try:
        ip = ipaddress.ip_address(entry)
        return [Target(original=entry, ip=str(ip))]
    except ValueError:
        pass
    # Hostname
    try:
        ip = socket.gethostbyname(entry)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve scope entry: {entry}") from exc
    return [Target(original=entry, ip=ip, hostname=entry)]


def parse_scope(entries: list[str], max_hosts: int = 1024) -> list[Target]:
    targets: list[Target] = []
    seen: set[str] = set()
    for raw in entries:
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        for target in _expand(entry, max_hosts):
            if target.ip not in seen:
                seen.add(target.ip)
                targets.append(target)
    if len(targets) > max_hosts:
        raise ValueError(
            f"Scope expands to {len(targets)} hosts, over the limit of {max_hosts}. "
            "Split the scope or raise --max-hosts deliberately."
        )
    if not targets:
        raise ValueError("Scope is empty. Add at least one target you are authorized to scan.")
    return targets


def load_scope_file(path: str, max_hosts: int = 1024) -> tuple[list[str], list[Target]]:
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    entries = [line.split("#", 1)[0].strip() for line in lines]
    entries = [e for e in entries if e]
    return entries, parse_scope(entries, max_hosts=max_hosts)


def parse_ports(spec: str) -> list[int]:
    """Parse 'common', '22,80,443', or '1-1024' into a sorted port list."""
    from .services import COMMON_PORTS

    spec = spec.strip().lower()
    if spec in ("common", "default", ""):
        return sorted(COMMON_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, _, end = part.partition("-")
            ports.update(range(int(start), int(end) + 1))
        elif part:
            ports.add(int(part))
    invalid = [p for p in ports if not 1 <= p <= 65535]
    if invalid or not ports:
        raise ValueError(f"Invalid port specification: {spec}")
    return sorted(ports)
