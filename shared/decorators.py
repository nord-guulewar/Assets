"""Reusable Flask route decorators."""

import functools
import logging
from flask import jsonify

logger = logging.getLogger(__name__)


def api_error_handler(fn):
    """Wrap a Flask view so unhandled exceptions return a JSON 500 response.

    Usage::

        @app.route('/api/example', methods=['POST'])
        @api_error_handler
        def example_endpoint():
            ...
    """

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as e:
            logger.error("API error in %s: %s", fn.__name__, e)
            return jsonify({"error": str(e)}), 500

    return wrapper
