"""Local scan history and drift detection (v0.4).

Opt-in SQLite store: nothing is saved unless the user passes
``--save-history``. Local-first by design — the network map never leaves
the machine. Findings get a stable fingerprint (check ID + host + port)
so the same issue is recognized across scans, enabling new / fixed /
regressed / persistent diffs and drift events (new host, host gone quiet,
new open port, banner change).
"""

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB = os.path.expanduser("~/.local/share/netscan/history.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    tool_version TEXT,
    scope TEXT NOT NULL,
    ports_scanned TEXT NOT NULL,
    summary TEXT NOT NULL,
    report TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_sightings (
    fingerprint TEXT NOT NULL,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    finding_id TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER,
    title TEXT,
    severity TEXT,
    PRIMARY KEY (fingerprint, scan_id)
);
"""


def fingerprint(finding: dict) -> str:
    key = f"{finding.get('id', '')}|{finding.get('host', '')}|{finding.get('port') or ''}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _connect(db_path: str) -> sqlite3.Connection:
    directory = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def save_scan(scan_dict: dict, db_path: str = DEFAULT_DB) -> int:
    """Store one scan report; return its history ID."""
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO scans (started_at, finished_at, tool_version, scope,"
            " ports_scanned, summary, report) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                scan_dict.get("started_at", ""),
                scan_dict.get("finished_at", ""),
                scan_dict.get("tool_version", ""),
                json.dumps(scan_dict.get("scope", [])),
                json.dumps(scan_dict.get("ports_scanned", [])),
                json.dumps(scan_dict.get("summary", {})),
                json.dumps(scan_dict),
            ),
        )
        scan_id = cursor.lastrowid
        for finding in scan_dict.get("findings", []):
            conn.execute(
                "INSERT OR REPLACE INTO finding_sightings"
                " (fingerprint, scan_id, finding_id, host, port, title, severity)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    fingerprint(finding), scan_id, finding.get("id", ""),
                    finding.get("host", ""), finding.get("port"),
                    finding.get("title", ""), finding.get("severity", ""),
                ),
            )
        conn.commit()
        return scan_id


def list_scans(db_path: str = DEFAULT_DB, limit: int = 20) -> list[dict]:
    if not os.path.exists(db_path):
        return []
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT id, started_at, finished_at, tool_version, scope, summary"
            " FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "tool_version": row["tool_version"],
            "scope": json.loads(row["scope"]),
            "summary": json.loads(row["summary"]),
        }
        for row in rows
    ]


def get_scan(scan_id: int, db_path: str = DEFAULT_DB) -> dict | None:
    if not os.path.exists(db_path):
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT id, report FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    if row is None:
        return None
    report = json.loads(row["report"])
    report["history_id"] = row["id"]
    return report


def latest_two(db_path: str = DEFAULT_DB) -> tuple[dict | None, dict | None]:
    """Return (previous, latest) scan reports, either may be None."""
    scans = list_scans(db_path, limit=2)
    if not scans:
        return None, None
    latest = get_scan(scans[0]["id"], db_path)
    previous = get_scan(scans[1]["id"], db_path) if len(scans) > 1 else None
    return previous, latest


def _finding_map(report: dict) -> dict[str, dict]:
    return {fingerprint(f): f for f in report.get("findings", [])}


def _first_seen(fingerprints: set[str], db_path: str) -> dict[str, str]:
    if not fingerprints or not os.path.exists(db_path):
        return {}
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT fs.fingerprint AS fp, MIN(s.started_at) AS first_seen"
            " FROM finding_sightings fs JOIN scans s ON s.id = fs.scan_id"
            " GROUP BY fs.fingerprint"
        ).fetchall()
    return {row["fp"]: row["first_seen"] for row in rows if row["fp"] in fingerprints}


def _seen_before(fingerprints: set[str], before_scan_id: int, db_path: str) -> set[str]:
    """Fingerprints sighted in any scan older than ``before_scan_id``."""
    if not fingerprints or not os.path.exists(db_path):
        return set()
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT DISTINCT fingerprint FROM finding_sightings WHERE scan_id < ?",
            (before_scan_id,),
        ).fetchall()
    return {row["fingerprint"] for row in rows} & fingerprints


def _age_days(first_seen: str, reference: str) -> int | None:
    try:
        start = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
        ref = datetime.fromisoformat(reference.replace("Z", "+00:00"))
    except ValueError:
        return None
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return max(0, (ref - start).days)


def _open_ports(report: dict) -> dict[str, dict[int, dict]]:
    result: dict[str, dict[int, dict]] = {}
    for host in report.get("hosts", []):
        ports = {
            p["port"]: p for p in host.get("ports", []) if p.get("state") == "open"
        }
        result[host.get("ip", "")] = ports
    return result


def _responding_hosts(report: dict) -> set[str]:
    return {
        h.get("ip", "") for h in report.get("hosts", []) if h.get("status") == "up"
    }


def diff_scans(previous: dict, latest: dict, db_path: str = DEFAULT_DB) -> dict:
    """Compare two scan reports: finding diffs plus drift events."""
    prev_map = _finding_map(previous)
    latest_map = _finding_map(latest)
    prev_id = previous.get("history_id", 0)

    new_fps = set(latest_map) - set(prev_map)
    fixed_fps = set(prev_map) - set(latest_map)
    persistent_fps = set(latest_map) & set(prev_map)

    # Regressed: absent in the previous scan but sighted before it.
    regressed_fps = _seen_before(new_fps, prev_id, db_path) if prev_id else set()
    truly_new_fps = new_fps - regressed_fps

    first_seen = _first_seen(persistent_fps, db_path)
    reference = latest.get("started_at", "")

    def describe(fps: set[str], source: dict[str, dict], with_age: bool = False) -> list[dict]:
        items = []
        for fp in sorted(fps):
            finding = source[fp]
            item = {
                "fingerprint": fp,
                "id": finding.get("id", ""),
                "title": finding.get("title", ""),
                "host": finding.get("host", ""),
                "port": finding.get("port"),
                "severity": finding.get("severity", ""),
            }
            if with_age and fp in first_seen:
                item["first_seen"] = first_seen[fp]
                item["age_days"] = _age_days(first_seen[fp], reference)
            items.append(item)
        return items

    # Drift: hosts and open ports.
    prev_hosts = _responding_hosts(previous)
    latest_hosts = _responding_hosts(latest)
    prev_ports = _open_ports(previous)
    latest_ports = _open_ports(latest)

    new_open_ports = []
    banner_changes = []
    for ip, ports in latest_ports.items():
        for port, detail in ports.items():
            if port not in prev_ports.get(ip, {}):
                if ip in prev_hosts:  # known host, brand-new port
                    new_open_ports.append(
                        {"host": ip, "port": port, "service": detail.get("service", "")}
                    )
            else:
                old_banner = prev_ports[ip][port].get("banner", "")
                new_banner = detail.get("banner", "")
                if old_banner != new_banner and (old_banner or new_banner):
                    banner_changes.append(
                        {"host": ip, "port": port,
                         "before": old_banner, "after": new_banner}
                    )
    closed_ports = [
        {"host": ip, "port": port}
        for ip, ports in prev_ports.items()
        for port in ports
        if port not in latest_ports.get(ip, {}) and ip in latest_hosts
    ]

    return {
        "from_scan": previous.get("history_id"),
        "to_scan": latest.get("history_id"),
        "from_started_at": previous.get("started_at", ""),
        "to_started_at": latest.get("started_at", ""),
        "new": describe(truly_new_fps, latest_map),
        "regressed": describe(regressed_fps, latest_map),
        "fixed": describe(fixed_fps, prev_map),
        "persistent": describe(persistent_fps, latest_map, with_age=True),
        "drift": {
            "new_hosts": sorted(latest_hosts - prev_hosts),
            "hosts_gone_quiet": sorted(prev_hosts - latest_hosts),
            "new_open_ports": sorted(new_open_ports, key=lambda x: (x["host"], x["port"])),
            "closed_ports": sorted(closed_ports, key=lambda x: (x["host"], x["port"])),
            "banner_changes": sorted(banner_changes, key=lambda x: (x["host"], x["port"])),
        },
    }


def diff_summary(diff: dict) -> str:
    drift = diff["drift"]
    return (
        f"{len(diff['new'])} new, {len(diff['regressed'])} regressed, "
        f"{len(diff['fixed'])} fixed, {len(diff['persistent'])} persistent; "
        f"drift: {len(drift['new_hosts'])} new host(s), "
        f"{len(drift['hosts_gone_quiet'])} gone quiet, "
        f"{len(drift['new_open_ports'])} new open port(s), "
        f"{len(drift['closed_ports'])} closed, "
        f"{len(drift['banner_changes'])} banner change(s)"
    )
