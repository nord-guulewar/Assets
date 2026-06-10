"""Tests for scanner_backend.py"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from importlib.machinery import SourceFileLoader

mod = SourceFileLoader(
    "scanner_backend",
    os.path.join(os.path.dirname(__file__), "..", "scanner_backend.py"),
).load_module()

NetworkScanner = mod.NetworkScanner
app = mod.app


# ---------------------------------------------------------------------------
# Vulnerability severity assessment
# ---------------------------------------------------------------------------

class TestAssessVulnerabilitySeverity:
    def test_high_for_vuln_keyword(self):
        scanner = NetworkScanner()
        assert scanner._assess_vulnerability_severity("http-vuln-cve2021", "details") == "high"

    def test_high_for_exploit_in_output(self):
        scanner = NetworkScanner()
        assert scanner._assess_vulnerability_severity("some-script", "remote exploit available") == "high"

    def test_medium_for_weak_keyword(self):
        scanner = NetworkScanner()
        assert scanner._assess_vulnerability_severity("ssl-weak-ciphers", "weak cipher detected") == "medium"

    def test_low_for_unknown(self):
        scanner = NetworkScanner()
        assert scanner._assess_vulnerability_severity("info-script", "informational output") == "low"


# ---------------------------------------------------------------------------
# Demo results
# ---------------------------------------------------------------------------

class TestGetDemoResults:
    def test_structure(self):
        scanner = NetworkScanner()
        results = scanner._get_demo_results("192.168.1.1")
        assert "summary" in results
        assert "vulnerabilities" in results
        assert "ports" in results
        assert results["summary"]["openPorts"] == 2

    def test_target_in_raw_output(self):
        scanner = NetworkScanner()
        results = scanner._get_demo_results("example.com")
        assert "example.com" in results["rawOutput"]


# ---------------------------------------------------------------------------
# Nmap XML parsing
# ---------------------------------------------------------------------------

class TestParseNmapXml:
    SAMPLE_XML = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <ports>
          <port portid="80" protocol="tcp">
            <state state="open"/>
            <service name="http" product="Apache" version="2.4"/>
          </port>
          <port portid="443" protocol="tcp">
            <state state="open"/>
            <service name="https"/>
          </port>
          <port portid="22" protocol="tcp">
            <state state="closed"/>
            <service name="ssh"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""

    def test_open_ports_counted(self):
        scanner = NetworkScanner()
        results = scanner._parse_nmap_xml(self.SAMPLE_XML, 1.5)
        assert results["summary"]["openPorts"] == 2

    def test_ports_data(self):
        scanner = NetworkScanner()
        results = scanner._parse_nmap_xml(self.SAMPLE_XML, 1.5)
        ports = [p["port"] for p in results["ports"]]
        assert 80 in ports
        assert 443 in ports
        assert 22 not in ports  # closed

    def test_scan_time(self):
        scanner = NetworkScanner()
        results = scanner._parse_nmap_xml(self.SAMPLE_XML, 2.3)
        assert results["summary"]["scanTime"] == "2.3s"

    def test_malformed_xml_falls_back(self):
        scanner = NetworkScanner()
        results = scanner._parse_nmap_xml("<bad xml", 0)
        # Should fall back to demo results
        assert "summary" in results


# ---------------------------------------------------------------------------
# Flask API tests
# ---------------------------------------------------------------------------

class TestScannerAPI:
    @pytest.fixture()
    def client(self):
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c

    def test_status_endpoint(self, client):
        resp = client.get("/api/status")
        assert resp.status_code == 200
        body = resp.get_json()
        assert "nmap_available" in body
        assert "timestamp" in body

    def test_scan_missing_target(self, client):
        resp = client.post("/api/scan", json={"scanType": "basic"})
        assert resp.status_code == 400

    def test_scan_invalid_target(self, client):
        resp = client.post("/api/scan", json={"target": "rm -rf /"})
        assert resp.status_code == 400

    def test_scan_valid_target(self, client):
        resp = client.post("/api/scan", json={"target": "127.0.0.1"})
        assert resp.status_code == 200
        body = resp.get_json()
        assert "summary" in body
