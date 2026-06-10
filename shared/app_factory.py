"""Flask application factory with standard logging and CORS setup."""

import logging
from flask import Flask
from flask_cors import CORS


def create_app(name: str = __name__) -> tuple:
    """Create and configure a Flask app with CORS and module-level logger.

    Returns:
        (app, logger) tuple ready for route registration.
    """
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger(name)

    app = Flask(name)
    CORS(app)

    return app, logger
