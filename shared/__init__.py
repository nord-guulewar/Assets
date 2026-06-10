"""
Shared utilities for security tool backends.

Provides common Flask app setup, error handling, input validation,
hashing, external tool discovery, and route helpers used across
all security-tool microservices.
"""

from shared.app_factory import create_app
from shared.decorators import api_error_handler
from shared.utils import (
    calculate_sha256,
    find_system_tool,
    format_duration,
    validate_hostname,
)
from shared.routes import register_status_route, register_index_route

__all__ = [
    "create_app",
    "api_error_handler",
    "calculate_sha256",
    "find_system_tool",
    "format_duration",
    "validate_hostname",
    "register_status_route",
    "register_index_route",
]
