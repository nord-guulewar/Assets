"""Reusable route helpers for security-tool backends."""

from datetime import datetime
from flask import Flask, jsonify

from shared.decorators import api_error_handler


def register_status_route(app: Flask, *, tool_name: str, version: str = "1.0.0",
                          extra_fields: dict | None = None) -> None:
    """Add a ``GET /api/status`` endpoint that returns tool metadata."""

    @app.route("/api/status")
    @api_error_handler
    def api_status():
        payload = {
            "tool": tool_name,
            "version": version,
            "timestamp": datetime.now().isoformat(),
        }
        if extra_fields:
            payload.update(extra_fields())
        return jsonify(payload)


def register_index_route(app: Flask, html_file: str) -> None:
    """Add a ``GET /`` endpoint that serves a static HTML file."""

    @app.route("/")
    def index():
        with open(html_file, "r") as fh:
            return fh.read()
