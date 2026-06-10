"""Tests for ssl-checker-backend.py"""

import os
import sys
from datetime import datetime, timedelta

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from importlib.machinery import SourceFileLoader

mod = SourceFileLoader(
    "ssl_checker_backend",
    os.path.join(os.path.dirname(__file__), "..", "ssl-checker-backend.py"),
).load_module()

SSLChecker = mod.SSLChecker
app = mod.app


@pytest.fixture()
def checker():
    return SSLChecker()


# ---------------------------------------------------------------------------
# OpenSSL output parsing
# ---------------------------------------------------------------------------

class TestParseOpensslOutput:
    SAMPLE_OUTPUT = (
        "subject=CN example.com\n"
        "issuer=CN R3 Lets Encrypt\n"
        "notBefore=Jan 15 00:00:00 2024 GMT\n"
        "notAfter=Apr 15 00:00:00 2025 GMT\n"
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBxTCCAWugAwIBAgIJAMH...\n"
        "-----END CERTIFICATE-----\n"
    )

    def test_subject_extracted(self, checker):
        data = checker._parse_openssl_output(self.SAMPLE_OUTPUT)
        assert "subject" in data

    def test_issuer_extracted(self, checker):
        data = checker._parse_openssl_output(self.SAMPLE_OUTPUT)
        assert "issuer" in data

    def test_not_before_extracted(self, checker):
        data = checker._parse_openssl_output(self.SAMPLE_OUTPUT)
        assert "notBefore" in data

    def test_not_after_extracted(self, checker):
        data = checker._parse_openssl_output(self.SAMPLE_OUTPUT)
        assert "notAfter" in data

    def test_certificate_extracted(self, checker):
        data = checker._parse_openssl_output(self.SAMPLE_OUTPUT)
        assert "BEGIN CERTIFICATE" in data.get("certificate", "")

    def test_empty_output(self, checker):
        data = checker._parse_openssl_output("")
        assert isinstance(data, dict)


# ---------------------------------------------------------------------------
# Date parsing
# ---------------------------------------------------------------------------

class TestParseOpensslDate:
    def test_valid_date_with_gmt(self, checker):
        result = checker._parse_openssl_date("Jan 15 00:00:00 2024 GMT")
        assert result is not None
        assert "2024" in result

    def test_valid_date_without_tz(self, checker):
        result = checker._parse_openssl_date("Jan 15 00:00:00 2024")
        assert result is not None

    def test_none_input(self, checker):
        assert checker._parse_openssl_date(None) is None

    def test_unparseable_returned_as_is(self, checker):
        result = checker._parse_openssl_date("not-a-date")
        assert result == "not-a-date"


# ---------------------------------------------------------------------------
# Days remaining
# ---------------------------------------------------------------------------

class TestCalculateDaysRemaining:
    def test_future_date(self, checker):
        future = (datetime.now() + timedelta(days=100)).isoformat()
        days = checker._calculate_days_remaining({"validTo": future})
        assert 99 <= days <= 101

    def test_past_date(self, checker):
        past = (datetime.now() - timedelta(days=10)).isoformat()
        days = checker._calculate_days_remaining({"validTo": past})
        assert days < 0

    def test_missing_date(self, checker):
        assert checker._calculate_days_remaining({}) == 0

    def test_none_date(self, checker):
        assert checker._calculate_days_remaining({"validTo": None}) == 0


# ---------------------------------------------------------------------------
# Status determination
# ---------------------------------------------------------------------------

class TestDetermineStatus:
    def test_expired(self, checker):
        assert checker._determine_status(-5, {}) == "expired"

    def test_critical(self, checker):
        assert checker._determine_status(15, {}) == "critical"

    def test_warning(self, checker):
        assert checker._determine_status(60, {}) == "warning"

    def test_valid(self, checker):
        assert checker._determine_status(200, {}) == "valid"

    def test_boundary_zero(self, checker):
        assert checker._determine_status(0, {}) == "expired"

    def test_boundary_30(self, checker):
        assert checker._determine_status(30, {}) == "critical"

    def test_boundary_90(self, checker):
        assert checker._determine_status(90, {}) == "warning"

    def test_boundary_91(self, checker):
        assert checker._determine_status(91, {}) == "valid"


# ---------------------------------------------------------------------------
# TLS version detection
# ---------------------------------------------------------------------------

class TestDetectTlsVersion:
    def test_tls_13(self, checker):
        assert checker._detect_tls_version("Protocol: TLSv1.3") == "TLSv1.3"

    def test_tls_12(self, checker):
        assert checker._detect_tls_version("Protocol: TLSv1.2") == "TLSv1.2"

    def test_ssl_version(self, checker):
        assert checker._detect_tls_version("Protocol: SSLv3.0") == "SSLv3.0"

    def test_unknown(self, checker):
        assert checker._detect_tls_version("no version info") == "Unknown"


class TestGetSslVersion:
    def test_known_versions(self, checker):
        assert checker._get_ssl_version("TLSv1.3") == "TLS 1.3"
        assert checker._get_ssl_version("TLSv1.2") == "TLS 1.2"
        assert checker._get_ssl_version("SSLv3") == "SSL 3.0"

    def test_unknown_version(self, checker):
        assert checker._get_ssl_version("something") == "something"

    def test_none(self, checker):
        assert checker._get_ssl_version(None) == "Unknown"


# ---------------------------------------------------------------------------
# Certificate chain extraction
# ---------------------------------------------------------------------------

class TestExtractCertificateChain:
    def test_with_cn_lines(self, checker):
        output = (
            "subject=CN=example.com\n"
            "issuer=CN=R3\n"
        )
        chain = checker._extract_certificate_chain(output)
        assert len(chain) >= 1
        assert chain[0]["subject"] == "example.com"

    def test_empty_output(self, checker):
        chain = checker._extract_certificate_chain("")
        assert isinstance(chain, list)


# ---------------------------------------------------------------------------
# Flask API tests
# ---------------------------------------------------------------------------

class TestSSLCheckerAPI:
    @pytest.fixture()
    def client(self):
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c

    def test_status_endpoint(self, client):
        resp = client.get("/api/status")
        assert resp.status_code == 200

    def test_check_ssl_missing_domain(self, client):
        resp = client.post("/api/check-ssl", json={})
        assert resp.status_code == 400
