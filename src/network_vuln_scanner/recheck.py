"""Targeted recheck: prove whether one finding is fixed.

Loads a previous JSON report, re-tests only the selected finding's
host/port (or domain), and emits a proof record comparing before/after
evidence with timestamps. This is the "Recheck → Prove" half of the
close-the-loop workflow.
"""

import hashlib
import json
from datetime import datetime, timezone

from . import __version__
from .dns_checks import check_domain_posture
from .scanner import scan_targets
from .scope import parse_scope


def load_report(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def select_finding(report: dict, finding_id: str, host: str = "", port: int | None = None) -> dict:
    matches = [
        f for f in report.get("findings", [])
        if f.get("id") == finding_id
        and (not host or f.get("host") == host)
        and (port is None or f.get("port") == port)
    ]
    if not matches:
        raise ValueError(
            f"No finding {finding_id}" + (f" on {host}" if host else "")
            + " in that report. Check the ID/host against the report."
        )
    if len(matches) > 1:
        locations = ", ".join(
            f"{m['host']}:{m.get('port') or '-'}" for m in matches
        )
        raise ValueError(
            f"Finding {finding_id} matches multiple locations ({locations}). "
            "Narrow it with --host and/or --port."
        )
    return matches[0]


def recheck_finding(
    original: dict,
    timeout: float = 2.0,
    dns_server: str = "1.1.1.1",
) -> dict:
    """Re-test one finding; return a proof record."""
    finding_id = original["id"]
    host = original["host"]
    port = original.get("port")
    checked_at = datetime.now(timezone.utc).isoformat()

    if finding_id.startswith("DNS-") and port is None:
        current = check_domain_posture(host, server=dns_server)
        still = [f for f in current if f.id == finding_id]
    elif finding_id == "DNS-006":
        targets = parse_scope([host], max_hosts=1)
        scan = scan_targets(targets, [host], [53], timeout=timeout, concurrency=1, rate=0)
        still = [f for f in scan.findings if f.id == finding_id and f.host == host]
    else:
        targets = parse_scope([host], max_hosts=1)
        scan = scan_targets(
            targets, [host], [port] if port else [80],
            timeout=timeout, concurrency=1, rate=0,
        )
        still = [
            f for f in scan.findings
            if f.id == finding_id and f.host == host and f.port == port
        ]

    fixed = not still
    proof = {
        "tool": "network-vuln-scanner",
        "tool_version": __version__,
        "rechecked_at": checked_at,
        "finding_id": finding_id,
        "title": original.get("title", ""),
        "host": host,
        "port": port,
        "verdict": "fixed" if fixed else "still_present",
        "before": {
            "evidence": original.get("evidence", ""),
            "severity": original.get("severity", ""),
        },
        "after": {
            "evidence": (
                "Finding no longer observed on targeted re-test."
                if fixed else still[0].evidence
            ),
        },
    }
    proof["proof_hash"] = hashlib.sha256(
        json.dumps(proof, sort_keys=True).encode()
    ).hexdigest()
    return proof


def write_proof(proof: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(proof, handle, indent=2)
        handle.write("\n")
