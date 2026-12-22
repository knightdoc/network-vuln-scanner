import pytest

from network_vuln_scanner.scope import parse_ports, parse_scope


def test_parse_scope_ip_cidr_range_and_comments():
    targets = parse_scope(["127.0.0.1", "192.168.1.0/30", "10.0.0.10-12", "# comment", ""])
    ips = [t.ip for t in targets]
    assert "127.0.0.1" in ips
    assert "192.168.1.1" in ips and "192.168.1.2" in ips
    assert ips[-3:] == ["10.0.0.10", "10.0.0.11", "10.0.0.12"]


def test_parse_scope_rejects_oversized_and_empty():
    with pytest.raises(ValueError):
        parse_scope(["10.0.0.0/16"], max_hosts=100)
    with pytest.raises(ValueError):
        parse_scope(["# nothing here"])


def test_parse_ports():
    assert 443 in parse_ports("common")
    assert parse_ports("443,22,80") == [22, 80, 443]
    assert parse_ports("8000-8002") == [8000, 8001, 8002]
    with pytest.raises(ValueError):
        parse_ports("99999")
