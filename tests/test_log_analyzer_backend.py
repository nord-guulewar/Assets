"""Tests for log-analyzer-backend.py"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from importlib.machinery import SourceFileLoader

mod = SourceFileLoader(
    "log_analyzer_backend",
    os.path.join(os.path.dirname(__file__), "..", "log-analyzer-backend.py"),
).load_module()

LogAnalyzer = mod.LogAnalyzer
app = mod.app


# ---------------------------------------------------------------------------
# Pattern loading
# ---------------------------------------------------------------------------

class TestPatternLoading:
    def test_load_patterns_returns_expected_types(self):
        analyzer = LogAnalyzer()
        for key in ("apache", "nginx", "system", "auth", "firewall"):
            assert key in analyzer.patterns
            assert len(analyzer.patterns[key]) > 0

    def test_load_security_patterns_non_empty(self):
        analyzer = LogAnalyzer()
        assert len(analyzer.security_patterns) > 0
        for p in analyzer.security_patterns:
            assert "regex" in p
            assert "severity" in p


# ---------------------------------------------------------------------------
# IP / timestamp extraction
# ---------------------------------------------------------------------------

class TestExtractIPAddresses:
    def test_single_ip(self):
        analyzer = LogAnalyzer()
        assert analyzer._extract_ip_addresses("request from 10.0.0.1 accepted") == ["10.0.0.1"]

    def test_multiple_ips(self):
        analyzer = LogAnalyzer()
        result = analyzer._extract_ip_addresses("src=192.168.1.1 dst=10.0.0.2")
        assert "192.168.1.1" in result
        assert "10.0.0.2" in result

    def test_no_ip(self):
        analyzer = LogAnalyzer()
        assert analyzer._extract_ip_addresses("no addresses here") == []


class TestExtractTimestamps:
    def test_iso_format(self):
        analyzer = LogAnalyzer()
        result = analyzer._extract_timestamps("2024-01-15 10:30:45 ERROR something")
        assert result == ["2024-01-15 10:30:45"]

    def test_apache_format(self):
        analyzer = LogAnalyzer()
        result = analyzer._extract_timestamps("10/Jan/2024:10:30:45 +0000")
        assert len(result) == 1

    def test_syslog_format(self):
        analyzer = LogAnalyzer()
        result = analyzer._extract_timestamps("Jan 15 10:30:45 host sshd[123]: msg")
        assert len(result) == 1

    def test_no_timestamp(self):
        analyzer = LogAnalyzer()
        assert analyzer._extract_timestamps("just text") == []


# ---------------------------------------------------------------------------
# Risk score
# ---------------------------------------------------------------------------

class TestCalculateRiskScore:
    def test_critical_base_score(self):
        analyzer = LogAnalyzer()
        assert analyzer._calculate_risk_score("critical", 0) == 10

    def test_low_base_score(self):
        analyzer = LogAnalyzer()
        assert analyzer._calculate_risk_score("low", 0) == 2

    def test_ip_bonus_capped(self):
        analyzer = LogAnalyzer()
        score = analyzer._calculate_risk_score("low", 10)
        assert score == 4.0  # 2 + min(5, 2)

    def test_unknown_severity(self):
        analyzer = LogAnalyzer()
        assert analyzer._calculate_risk_score("unknown", 0) == 2


# ---------------------------------------------------------------------------
# Security event detection
# ---------------------------------------------------------------------------

class TestDetectSecurityEvents:
    def test_sql_injection_detected(self):
        analyzer = LogAnalyzer()
        lines = ['GET /page?id=1 UNION SELECT * FROM users HTTP/1.1']
        events = analyzer._detect_security_events(lines, "security")
        assert any(e["type"] == "Injection Attack" for e in events)

    def test_xss_detected(self):
        analyzer = LogAnalyzer()
        lines = ['<script>alert(1)</script>']
        events = analyzer._detect_security_events(lines, "security")
        assert any(e["type"] == "XSS Attack" for e in events)

    def test_path_traversal_detected(self):
        analyzer = LogAnalyzer()
        lines = ['GET /../../etc/passwd HTTP/1.1']
        events = analyzer._detect_security_events(lines, "security")
        assert any(e["type"] == "Path Traversal" for e in events)

    def test_brute_force_detected(self):
        analyzer = LogAnalyzer()
        lines = ['authentication failed for user admin']
        events = analyzer._detect_security_events(lines, "security")
        assert any(e["type"] == "Brute Force" for e in events)

    def test_clean_log_no_events(self):
        analyzer = LogAnalyzer()
        lines = ['200 OK done fine']
        events = analyzer._detect_security_events(lines, "security")
        assert len(events) == 0


# ---------------------------------------------------------------------------
# Full analysis
# ---------------------------------------------------------------------------

class TestAnalyzeLog:
    def test_returns_expected_keys(self):
        analyzer = LogAnalyzer()
        content = "192.168.1.1 - - [10/Jan/2024:10:00:00 +0000] \"GET / HTTP/1.1\" 200 1234"
        result = analyzer.analyze_log(content, "access.log", "apache", "security")
        assert "summary" in result
        assert "patternMatches" in result
        assert "securityEvents" in result
        assert "preview" in result
        assert "analysis" in result

    def test_empty_content(self):
        analyzer = LogAnalyzer()
        result = analyzer.analyze_log("", "empty.log", "system", "security")
        assert result["summary"] is not None


# ---------------------------------------------------------------------------
# Flask API tests
# ---------------------------------------------------------------------------

class TestLogAnalyzerAPI:
    @pytest.fixture()
    def client(self):
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c

    def test_status_endpoint(self, client):
        resp = client.get("/api/status")
        assert resp.status_code == 200
        body = resp.get_json()
        assert "analyzer" in body
        assert "patterns_loaded" in body

    def test_analyze_missing_content(self, client):
        resp = client.post("/api/analyze-log", json={})
        assert resp.status_code == 400

    def test_analyze_valid(self, client):
        resp = client.post("/api/analyze-log", json={
            "content": "192.168.1.1 - GET /index.html 200",
            "fileName": "test.log",
            "logType": "apache",
            "analysisFocus": "security",
        })
        assert resp.status_code == 200
        body = resp.get_json()
        assert "summary" in body
