"""Flask application factory with structured logging, RBAC, CSRF, and rate limiting."""

from __future__ import annotations

import logging
import secrets
from datetime import timedelta
from logging.handlers import RotatingFileHandler

from flask import Flask, g, jsonify, request, session as flask_session
from werkzeug.middleware.proxy_fix import ProxyFix

from app.models.database import init_db
from app.routes.api import api_bp
from app.routes.auth import auth_bp
from app.routes.views import views_bp
from app.services.auth_service import (
    SlidingWindowRateLimiter,
    load_current_user,
    seed_roles_and_default_admin,
)
from config.settings import AppConfig, get_config
from traffic_analysis.stream_processor import StreamEventBus, StreamManager


def _configure_logging(app: Flask, cfg: AppConfig) -> None:
    """Configure console and rotating file logging."""
    cfg.logs_dir.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )

    file_handler = RotatingFileHandler(
        cfg.logs_dir / "soc_platform.log",
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.INFO)

    if not app.logger.handlers:
        app.logger.addHandler(file_handler)
    app.logger.setLevel(logging.INFO)


def create_app(config: AppConfig | None = None) -> Flask:
    """Create and configure the Flask SOC application."""
    cfg = config or get_config()

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["SECRET_KEY"] = cfg.secret_key
    app.config["MAX_CONTENT_LENGTH"] = cfg.max_upload_bytes
    app.config["APP_CONFIG"] = cfg
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
        seconds=cfg.session_ttl_seconds
    )
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    engine, session_factory = init_db(cfg.database_url)
    app.extensions["db_engine"] = engine
    app.extensions["session_factory"] = session_factory
    app.extensions["rate_limiter"] = SlidingWindowRateLimiter()
    event_bus = StreamEventBus()
    app.extensions["stream_event_bus"] = event_bus
    app.extensions["stream_manager"] = StreamManager(event_bus)

    with session_factory() as db:
        seed_roles_and_default_admin(db, cfg)

    _configure_logging(app, cfg)

    @app.before_request
    def _security_before_request():
        g.current_user = load_current_user()

        if (
            cfg.csrf_enabled
            and request.method in ("POST", "PUT", "PATCH", "DELETE")
            and request.path != "/api/auth/login"
        ):
            expected = flask_session.get("csrf_token")
            provided = request.headers.get("X-CSRF-Token") or request.form.get(
                "csrf_token"
            )
            if (
                not expected
                or not provided
                or not secrets.compare_digest(str(expected), str(provided))
            ):
                return jsonify({"error": "Invalid or missing CSRF token."}), 403

    app.register_blueprint(auth_bp)
    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp)

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(413)
    def payload_too_large(_err):
        return jsonify({"error": "Uploaded file exceeds maximum allowed size."}), 413

    @app.errorhandler(500)
    def internal_error(err):
        app.logger.exception("Unhandled server error: %s", err)
        return jsonify({"error": "Internal server error."}), 500

    return app
