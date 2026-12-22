"""Close-the-loop: guidance enrichment and targeted recheck proof."""

import pytest

from network_vuln_scanner import recheck as recheck_module
from network_vuln_scanner.guidance import enrich
from network_vuln_scanner.models import Confidence, Finding, Severity
from network_vuln_scanner.recheck import select_finding


def _finding(fid="HTTP-002"):
    return Finding(
        id=fid, title="Directory listing enabled", severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED, host="10.0.0.5", port=8080,
        evidence="Index of /", remediation="Disable autoindex.",
    )


def test_guidance_enriches_known_finding():
    finding = enrich(_finding())
    assert "exposes" in finding.why_it_matters
    assert any("autoindex" in step for step in finding.fix_steps)
    assert finding.effort and finding.downtime_risk
    assert "netscan recheck" in finding.verify


def test_guidance_fallback_for_unknown_finding():
    finding = enrich(_finding("NET-001"))
    assert finding.why_it_matters
    assert finding.fix_steps == ["Disable autoindex."]


def test_select_finding_narrows_by_host():
    report = {"findings": [
        {"id": "HTTP-002", "host": "10.0.0.5", "port": 80},
        {"id": "HTTP-002", "host": "10.0.0.6", "port": 80},
    ]}
    assert select_finding(report, "HTTP-002", host="10.0.0.6")["host"] == "10.0.0.6"
    with pytest.raises(ValueError, match="multiple"):
        select_finding(report, "HTTP-002")
    with pytest.raises(ValueError, match="No finding"):
        select_finding(report, "SMB-001")


def test_recheck_proof_fixed(monkeypatch):
    class FakeScan:
        findings = []
    monkeypatch.setattr(recheck_module, "scan_targets", lambda *a, **k: FakeScan())
    proof = recheck_module.recheck_finding(
        {"id": "HTTP-002", "title": "Directory listing enabled",
         "host": "127.0.0.1", "port": 18081, "evidence": "Index of /",
         "severity": "medium"}
    )
    assert proof["verdict"] == "fixed"
    assert proof["before"]["evidence"] == "Index of /"
    assert len(proof["proof_hash"]) == 64
