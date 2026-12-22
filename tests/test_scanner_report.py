import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from network_vuln_scanner.report import render_html, write_json_report
from network_vuln_scanner.scanner import scan_targets
from network_vuln_scanner.scope import parse_scope


class Handler(BaseHTTPRequestHandler):
    server_version = "LabHTTP/1.0"

    def do_GET(self):
        body = b"<html><head><title>Lab Server</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_scan_local_http_and_report(tmp_path):
    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # A closed port for contrast.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]

        targets = parse_scope(["127.0.0.1"])
        scan = scan_targets(targets, ["127.0.0.1"], [port, closed_port], timeout=2.0)

        host = scan.hosts[0]
        assert host.status == "up"
        open_ports = {p.port: p for p in host.open_ports}
        assert port in open_ports
        assert open_ports[port].details["http"]["title"] == "Lab Server"
        # Missing security headers should be reported.
        assert any(f.id == "HTTP-001" for f in scan.findings)

        html = render_html(scan)
        assert "Network Scan Report" in html
        assert "Executive Summary" in html
        assert "Lab Server" in html

        json_path = tmp_path / "report.json"
        write_json_report(scan, str(json_path))
        data = json.loads(json_path.read_text())
        assert data["summary"]["open_ports"] == 1
        assert data["hosts"][0]["ip"] == "127.0.0.1"
    finally:
        server.shutdown()
