"""Common helper functions shared across security-tool backends."""

import hashlib
import os
import re
import subprocess


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def calculate_sha256(data: str) -> str:
    """Return the hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def calculate_file_hash(file_path: str, algorithm: str = "sha256") -> str:
    """Stream-hash a file on disk and return its hex digest."""
    hash_func = getattr(hashlib, algorithm)()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_func.update(chunk)
    return hash_func.hexdigest()


# ---------------------------------------------------------------------------
# External-tool discovery
# ---------------------------------------------------------------------------

def find_system_tool(tool_name: str, extra_paths: list | None = None) -> str | None:
    """Locate a system executable by name.

    First tries ``which`` (Unix).  If that fails, checks *extra_paths*
    (useful for common Windows install locations).

    Returns the path string or ``None``.
    """
    try:
        result = subprocess.run(
            ["which", tool_name], capture_output=True, text=True
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass

    for path in extra_paths or []:
        if os.path.exists(path):
            return path

    return None


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.\-]+$")


def validate_hostname(value: str) -> bool:
    """Return True when *value* looks like a valid hostname or IP literal."""
    return bool(_HOSTNAME_RE.match(value))


# ---------------------------------------------------------------------------
# Time formatting
# ---------------------------------------------------------------------------

def format_duration(seconds: float) -> str:
    """Format *seconds* into a human-readable duration string."""
    if seconds < 1:
        return "Instant"
    if seconds < 60:
        return f"{round(seconds)} seconds"
    if seconds < 3600:
        return f"{round(seconds / 60)} minutes"
    if seconds < 86400:
        return f"{round(seconds / 3600)} hours"
    if seconds < 2592000:
        return f"{round(seconds / 86400)} days"
    if seconds < 31536000:
        return f"{round(seconds / 2592000)} months"
    if seconds < 3153600000:
        return f"{round(seconds / 31536000)} years"
    return f"{round(seconds / 3153600000)} centuries"
