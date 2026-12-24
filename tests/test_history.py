"""v0.4 history + drift: fingerprints, diffs, regression, opt-in storage."""

import os

from network_vuln_scanner.history import (
    diff_scans,
    fingerprint,
    get_scan,
    latest_two,
    list_scans,
    save_scan,
)


def _report(started, findings, hosts=None):
    return {
        "started_at": started,
        "finished_at": started,
        "tool_version": "0.4.0",
        "scope": ["127.0.0.1"],
        "ports_scanned": [18080],
        "summary": {"hosts_in_scope": 1, "hosts_responding": 1,
                    "open_ports": 1, "findings_total": len(findings),
                    "findings_by_severity": {"critical": 0, "high": 0,
                                             "medium": len(findings),
                                             "low": 0, "info": 0}},
        "hosts": hosts or [{
            "target": "127.0.0.1", "ip": "127.0.0.1", "hostname": "localhost",
            "status": "up",
            "ports": [{"port": 18080, "state": "open", "service": "unknown",
                       "banner": "Python", "latency_ms": 1.0, "details": {}}],
        }],
        "findings": findings,
    }


def _finding(fid="HTTP-002", host="127.0.0.1", port=18080, evidence="Index of /"):
    return {"id": fid, "title": "Directory listing enabled", "host": host,
            "port": port, "severity": "medium", "evidence": evidence}


def test_fingerprint_stable_across_evidence_changes():
    assert fingerprint(_finding(evidence="a")) == fingerprint(_finding(evidence="b"))
    assert fingerprint(_finding()) != fingerprint(_finding(fid="HTTP-001"))


def test_history_roundtrip_and_opt_in(tmp_path):
    db = str(tmp_path / "history.db")
    assert list_scans(db) == []
    assert not os.path.exists(db)  # listing must not create the DB
    scan_id = save_scan(_report("2026-12-24T00:00:00+00:00", [_finding()]), db)
    assert scan_id == 1
    assert list_scans(db)[0]["id"] == 1
    assert get_scan(1, db)["findings"][0]["id"] == "HTTP-002"


def test_diff_new_fixed_persistent_and_drift(tmp_path):
    db = str(tmp_path / "history.db")
    save_scan(_report("2026-12-20T00:00:00+00:00",
                      [_finding(), _finding("HTTP-001")]), db)
    hosts = [{
        "target": "127.0.0.1", "ip": "127.0.0.1", "hostname": "localhost",
        "status": "up",
        "ports": [
            {"port": 18080, "state": "open", "service": "unknown",
             "banner": "Python", "latency_ms": 1.0, "details": {}},
            {"port": 22, "state": "open", "service": "ssh",
             "banner": "OpenSSH", "latency_ms": 1.0, "details": {}},
        ],
    }]
    save_scan(_report("2026-12-24T00:00:00+00:00",
                      [_finding(), _finding("NET-001", port=22)], hosts=hosts), db)
    previous, latest = latest_two(db)
    diff = diff_scans(previous, latest, db_path=db)
    assert [f["id"] for f in diff["new"]] == ["NET-001"]
    assert [f["id"] for f in diff["fixed"]] == ["HTTP-001"]
    assert [f["id"] for f in diff["persistent"]] == ["HTTP-002"]
    assert diff["persistent"][0]["age_days"] == 4
    assert diff["drift"]["new_open_ports"] == [
        {"host": "127.0.0.1", "port": 22, "service": "ssh"}
    ]


def test_diff_detects_regression(tmp_path):
    db = str(tmp_path / "history.db")
    save_scan(_report("2026-12-20T00:00:00+00:00", [_finding()]), db)
    save_scan(_report("2026-12-22T00:00:00+00:00", []), db)  # fixed
    save_scan(_report("2026-12-24T00:00:00+00:00", [_finding()]), db)  # back
    previous, latest = latest_two(db)
    diff = diff_scans(previous, latest, db_path=db)
    assert [f["id"] for f in diff["regressed"]] == ["HTTP-002"]
    assert diff["new"] == []
