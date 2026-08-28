"""Tests for password-analyzer-backend.py"""

import math
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from importlib.machinery import SourceFileLoader

mod = SourceFileLoader(
    "password_analyzer_backend",
    os.path.join(os.path.dirname(__file__), "..", "password-analyzer-backend.py"),
).load_module()

PasswordAnalyzer = mod.PasswordAnalyzer
app = mod.app


@pytest.fixture()
def analyzer():
    return PasswordAnalyzer()


# ---------------------------------------------------------------------------
# Shannon entropy
# ---------------------------------------------------------------------------

class TestShannonEntropy:
    def test_empty_password(self, analyzer):
        assert analyzer._calculate_shannon_entropy("") == 0

    def test_single_char(self, analyzer):
        assert analyzer._calculate_shannon_entropy("a") == 0

    def test_repeated_char(self, analyzer):
        assert analyzer._calculate_shannon_entropy("aaaa") == 0

    def test_two_distinct_chars(self, analyzer):
        entropy = analyzer._calculate_shannon_entropy("ab")
        assert abs(entropy - 1.0) < 0.001

    def test_higher_entropy_for_diverse_chars(self, analyzer):
        low = analyzer._calculate_shannon_entropy("aabb")
        high = analyzer._calculate_shannon_entropy("abcd")
        assert high > low


# ---------------------------------------------------------------------------
# Strength determination
# ---------------------------------------------------------------------------

class TestDetermineStrength:
    def test_very_weak(self, analyzer):
        assert analyzer._determine_strength(10) == "very-weak"

    def test_weak(self, analyzer):
        assert analyzer._determine_strength(30) == "weak"

    def test_medium(self, analyzer):
        assert analyzer._determine_strength(50) == "medium"

    def test_strong(self, analyzer):
        assert analyzer._determine_strength(100) == "strong"

    def test_very_strong(self, analyzer):
        assert analyzer._determine_strength(200) == "very-strong"


# ---------------------------------------------------------------------------
# Charset size
# ---------------------------------------------------------------------------

class TestGetCharsetSize:
    def test_lowercase_only(self, analyzer):
        assert analyzer._get_charset_size("abc") == 26

    def test_uppercase_only(self, analyzer):
        assert analyzer._get_charset_size("ABC") == 26

    def test_digits_only(self, analyzer):
        assert analyzer._get_charset_size("123") == 10

    def test_special_only(self, analyzer):
        assert analyzer._get_charset_size("!@#") == 32

    def test_mixed(self, analyzer):
        assert analyzer._get_charset_size("aA1!") == 94  # 26+26+10+32

    def test_empty_returns_1(self, analyzer):
        assert analyzer._get_charset_size("") == 1


# ---------------------------------------------------------------------------
# Common password check
# ---------------------------------------------------------------------------

class TestIsCommonPassword:
    def test_common_password(self, analyzer):
        assert analyzer._is_common_password("password") is True

    def test_case_insensitive(self, analyzer):
        assert analyzer._is_common_password("PASSWORD") is True

    def test_not_common(self, analyzer):
        assert analyzer._is_common_password("xK9!mZ@pL2$q") is False


# ---------------------------------------------------------------------------
# Format time
# ---------------------------------------------------------------------------

class TestFormatTime:
    def test_instant(self, analyzer):
        assert analyzer._format_time(0.5) == "Instant"

    def test_seconds(self, analyzer):
        assert "seconds" in analyzer._format_time(30)

    def test_minutes(self, analyzer):
        assert "minutes" in analyzer._format_time(120)

    def test_hours(self, analyzer):
        assert "hours" in analyzer._format_time(7200)

    def test_days(self, analyzer):
        assert "days" in analyzer._format_time(172800)

    def test_months(self, analyzer):
        assert "months" in analyzer._format_time(5184000)

    def test_years(self, analyzer):
        assert "years" in analyzer._format_time(63072000)

    def test_centuries(self, analyzer):
        assert "centuries" in analyzer._format_time(3.2e11)


# ---------------------------------------------------------------------------
# Character analysis
# ---------------------------------------------------------------------------

class TestAnalyzeCharacters:
    def test_all_types(self, analyzer):
        analysis = analyzer._analyze_characters("aA1!")
        assert analysis["types"]["lowercase"] is True
        assert analysis["types"]["uppercase"] is True
        assert analysis["types"]["digits"] is True
        assert analysis["types"]["special"] is True

    def test_unique_chars(self, analyzer):
        analysis = analyzer._analyze_characters("aabb")
        assert analysis["unique_chars"] == 2
        assert analysis["repeated_chars"] == 2


# ---------------------------------------------------------------------------
# Pattern checks
# ---------------------------------------------------------------------------

class TestPatternChecks:
    def test_common_patterns_detected(self, analyzer):
        assert analyzer._has_common_patterns("password123") is True

    def test_no_common_patterns(self, analyzer):
        assert analyzer._has_common_patterns("xK9!mZ@p") is False

    def test_dictionary_words_detected(self, analyzer):
        assert analyzer._has_dictionary_words("mysecuritykey") is True

    def test_no_dictionary_words(self, analyzer):
        assert analyzer._has_dictionary_words("xk9mzp") is False

    def test_mixed_characters_pass(self, analyzer):
        assert analyzer._has_mixed_characters("aA1!") is True

    def test_mixed_characters_fail(self, analyzer):
        assert analyzer._has_mixed_characters("abc") is False

    def test_repeated_characters(self, analyzer):
        assert analyzer._has_repeated_characters("aaab") is True

    def test_no_repeated_characters(self, analyzer):
        assert analyzer._has_repeated_characters("abcd") is False

    def test_sequential_characters(self, analyzer):
        assert analyzer._has_sequential_characters("abc") is True

    def test_sequential_digits(self, analyzer):
        assert analyzer._has_sequential_characters("123") is True

    def test_no_sequential(self, analyzer):
        assert analyzer._has_sequential_characters("axz") is False


# ---------------------------------------------------------------------------
# Complexity score
# ---------------------------------------------------------------------------

class TestComplexityScore:
    def test_short_weak_password(self, analyzer):
        score = analyzer._calculate_complexity_score("abc")
        assert 0 <= score <= 100

    def test_strong_password_higher(self, analyzer):
        weak = analyzer._calculate_complexity_score("abc")
        strong = analyzer._calculate_complexity_score("xK9!mZ@pL2$qW5")
        assert strong > weak

    def test_common_pattern_penalty(self, analyzer):
        no_pattern = analyzer._calculate_complexity_score("xK9!mZ@pL2")
        with_pattern = analyzer._calculate_complexity_score("password12")
        assert no_pattern > with_pattern


# ---------------------------------------------------------------------------
# Full analysis
# ---------------------------------------------------------------------------

class TestAnalyzePassword:
    def test_returns_expected_keys(self, analyzer):
        result = analyzer.analyze_password("TestP@ss123!")
        for key in ("entropy", "strength", "crackTime", "characterCount",
                     "complexityScore", "characterTypes", "securityChecks",
                     "recommendations", "analysis"):
            assert key in result

    def test_character_count(self, analyzer):
        result = analyzer.analyze_password("hello")
        assert result["characterCount"] == 5


# ---------------------------------------------------------------------------
# Flask API tests
# ---------------------------------------------------------------------------

class TestPasswordAnalyzerAPI:
    @pytest.fixture()
    def client(self):
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c

    def test_status(self, client):
        resp = client.get("/api/status")
        assert resp.status_code == 200

    def test_analyze_password(self, client):
        resp = client.post("/api/analyze-password", json={"password": "Test123!"})
        assert resp.status_code == 200
        body = resp.get_json()
        assert "entropy" in body

    def test_analyze_missing_password(self, client):
        resp = client.post("/api/analyze-password", json={})
        assert resp.status_code == 400

    def test_generate_password(self, client):
        resp = client.post("/api/generate-password", json={
            "length": 16,
            "useUppercase": True,
            "useLowercase": True,
            "useDigits": True,
            "useSpecial": True,
        })
        assert resp.status_code == 200
        body = resp.get_json()
        assert "password" in body
        assert len(body["password"]) == 16
