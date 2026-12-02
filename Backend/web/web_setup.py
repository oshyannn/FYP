"""Attaches the secure API layer (rate limits, headers, bearer auth, routes) to the Flask app."""
from __future__ import annotations

from flask import g, jsonify, request
from werkzeug.exceptions import HTTPException

import config
from web import db
from web.extensions import limiter
from web.guards import load_current_user


def init_web(app):
    problems = config.validate()
    if problems:
        raise RuntimeError("Auth settings problem:\n - " + "\n - ".join(problems))

    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        MAX_CONTENT_LENGTH=4 * 1024 * 1024,      # 4 MB (allows internal dynamic scanner callback with rendered DOM)
        RATELIMIT_STORAGE_URI="memory://",       # single process; use Redis if you ever run several workers
    )
    db.init_pool(config.DATABASE_URL)

    # Load authenticated user BEFORE limiter.init_app(app) so rate_limit_key() can key by g.user["id"]
    @app.before_request
    def _load_user():
        g.user = None
        if request.endpoint not in (None, "static", "health_endpoint"):
            load_current_user()                  # no Authorization header = no database work

    limiter.init_app(app)

    from web.controllers.api_auth import bp
    app.register_blueprint(bp)
    from web.controllers.verify_pages import bp as verify_bp
    app.register_blueprint(verify_bp)
    from web.controllers.scans import bp as scans_bp
    app.register_blueprint(scans_bp)
    from web.controllers.employers import bp as employers_bp
    app.register_blueprint(employers_bp)
    from web.controllers.threats import bp as threats_bp
    app.register_blueprint(threats_bp)
    from web.controllers.feedback import bp as feedback_bp
    app.register_blueprint(feedback_bp)
    from web.controllers.dashboard import bp as dashboard_bp
    app.register_blueprint(dashboard_bp)
    from web.controllers.whitelist import bp as whitelist_bp
    app.register_blueprint(whitelist_bp)
    from web.controllers.submissions import bp as submissions_bp
    app.register_blueprint(submissions_bp)
    from web.controllers.user_admin import bp as user_admin_bp
    app.register_blueprint(user_admin_bp)
    from web.controllers.password_reset import bp as password_reset_bp
    app.register_blueprint(password_reset_bp)
    from web.controllers.staff_accounts import bp as staff_accounts_bp
    app.register_blueprint(staff_accounts_bp)
    from web.controllers.system_lists import bp as system_lists_bp
    app.register_blueprint(system_lists_bp)
    from web.controllers.site_rules import bp as site_rules_bp
    app.register_blueprint(site_rules_bp)
    from web.controllers.saved_urls import bp as saved_urls_bp
    app.register_blueprint(saved_urls_bp)
    from web.controllers.lists_view import bp as lists_view_bp
    app.register_blueprint(lists_view_bp)
    from web.controllers.adblock import bp as adblock_bp
    app.register_blueprint(adblock_bp)
    from web.controllers.activity import bp as activity_bp
    app.register_blueprint(activity_bp)
    from web.controllers.browser_activity import bp as browser_activity_bp
    app.register_blueprint(browser_activity_bp)

    def _origin_allowed(origin: str | None) -> bool:
        if not origin:
            return False
        if origin in config.CORS_ORIGINS:
            return True
        if origin.startswith("chrome-extension://"):
            return True
        if origin in ("null", "file://", "app://.") or origin.startswith("http://127.0.0.1:") or origin.startswith("http://localhost:"):
            return True
        return False

    @app.before_request
    def _cors_preflight():
        if request.method == "OPTIONS":
            resp = app.make_default_options_response()
            origin = request.headers.get("Origin")
            if _origin_allowed(origin):
                resp.headers["Access-Control-Allow-Origin"] = origin
                resp.headers["Vary"] = "Origin"
                resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
                resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
                resp.headers["Access-Control-Max-Age"] = "86400"
            return resp

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        if config.HTTPS:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        origin = request.headers.get("Origin")
        if _origin_allowed(origin):
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
            resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        return resp

    @app.errorhandler(HTTPException)
    def _json_errors(e):
        message = "Too many requests. Try again later." if e.code == 429 else e.name
        return jsonify({"error": {"code": e.name.lower().replace(" ", "_"), "message": message}}), e.code
