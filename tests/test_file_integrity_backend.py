"""Tests for file-integrity-backend.py"""

import hashlib
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from importlib.machinery import SourceFileLoader

mod = SourceFileLoader(
    "file_integrity_backend",
    os.path.join(os.path.dirname(__file__), "..", "file-integrity-backend.py"),
).load_module()

FileIntegrityMonitor = mod.FileIntegrityMonitor
app = mod.app


# ---------------------------------------------------------------------------
# Unit tests for FileIntegrityMonitor
# ---------------------------------------------------------------------------

class TestCalculateFileHash:
    def test_sha256_hash_matches(self, tmp_path):
        f = tmp_path / "sample.txt"
        f.write_bytes(b"hello world")
        expected = hashlib.sha256(b"hello world").hexdigest()
        monitor = FileIntegrityMonitor()
        assert monitor.calculate_file_hash(str(f), "sha256") == expected

    def test_md5_hash_matches(self, tmp_path):
        f = tmp_path / "sample.txt"
        f.write_bytes(b"test data")
        expected = hashlib.md5(b"test data").hexdigest()
        monitor = FileIntegrityMonitor()
        assert monitor.calculate_file_hash(str(f), "md5") == expected

    def test_sha512_hash_matches(self, tmp_path):
        f = tmp_path / "sample.txt"
        f.write_bytes(b"some content")
        expected = hashlib.sha512(b"some content").hexdigest()
        monitor = FileIntegrityMonitor()
        assert monitor.calculate_file_hash(str(f), "sha512") == expected

    def test_empty_file(self, tmp_path):
        f = tmp_path / "empty.txt"
        f.write_bytes(b"")
        expected = hashlib.sha256(b"").hexdigest()
        monitor = FileIntegrityMonitor()
        assert monitor.calculate_file_hash(str(f), "sha256") == expected


class TestMonitorFiles:
    def test_one_time_mode_marks_valid(self, tmp_path):
        f = tmp_path / "a.txt"
        f.write_bytes(b"data")
        monitor = FileIntegrityMonitor()
        results = monitor.monitor_files([str(f)], "sha256", "one-time")
        assert results["summary"]["totalFiles"] == 1
        assert results["summary"]["validFiles"] == 1
        assert results["summary"]["modifiedFiles"] == 0
        assert results["files"][0]["status"] == "valid"

    def test_multiple_files(self, tmp_path):
        files = []
        for i in range(3):
            f = tmp_path / f"file{i}.txt"
            f.write_bytes(f"content{i}".encode())
            files.append(str(f))
        monitor = FileIntegrityMonitor()
        results = monitor.monitor_files(files, "sha256", "one-time")
        assert results["summary"]["totalFiles"] == 3
        assert results["summary"]["validFiles"] == 3

    def test_nonexistent_file_skipped(self, tmp_path):
        monitor = FileIntegrityMonitor()
        results = monitor.monitor_files(["/nonexistent/path.txt"], "sha256", "one-time")
        assert results["summary"]["totalFiles"] == 0

    def test_report_message(self, tmp_path):
        f = tmp_path / "a.txt"
        f.write_bytes(b"x")
        monitor = FileIntegrityMonitor()
        results = monitor.monitor_files([str(f)])
        assert "Verified 1 files" in results["report"]["message"]


class TestCompareWithBaseline:
    def test_first_check_is_valid(self):
        monitor = FileIntegrityMonitor()
        assert monitor._compare_with_baseline("/some/file", "abc123") == "valid"

    def test_same_hash_is_valid(self):
        monitor = FileIntegrityMonitor()
        monitor._compare_with_baseline("/some/file", "abc123")
        assert monitor._compare_with_baseline("/some/file", "abc123") == "valid"

    def test_different_hash_is_modified(self):
        monitor = FileIntegrityMonitor()
        monitor._compare_with_baseline("/some/file", "abc123")
        assert monitor._compare_with_baseline("/some/file", "def456") == "modified"

    def test_continuous_mode_uses_baseline(self, tmp_path):
        f = tmp_path / "a.txt"
        f.write_bytes(b"original")
        monitor = FileIntegrityMonitor()
        r1 = monitor.monitor_files([str(f)], "sha256", "continuous")
        assert r1["files"][0]["status"] == "valid"

        f.write_bytes(b"modified")
        r2 = monitor.monitor_files([str(f)], "sha256", "continuous")
        assert r2["files"][0]["status"] == "modified"


# ---------------------------------------------------------------------------
# Flask API tests
# ---------------------------------------------------------------------------

class TestFileIntegrityAPI:
    @pytest.fixture()
    def client(self):
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c

    def test_monitor_no_files_returns_400(self, client):
        resp = client.post("/api/monitor-integrity")
        assert resp.status_code == 400

    def test_monitor_with_file(self, client, tmp_path):
        import io
        data = {"algorithm": "sha256", "mode": "one-time"}
        data["files"] = (io.BytesIO(b"hello"), "test.txt")
        resp = client.post(
            "/api/monitor-integrity",
            data=data,
            content_type="multipart/form-data",
        )
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["summary"]["totalFiles"] == 1
