"""Authentication, session management, and admin RBAC endpoints."""

from __future__ import annotations

import json
from flask import Blueprint, current_app, g, jsonify, render_template, request, session as flask_session

from app.models.database import ActivityLog, LoginAudit, Role, User
from app.services.auth_service import (
    authenticate_user,
    create_user,
    get_or_create_csrf_token,
    require_auth,
    require_role,
    start_user_session,
)


auth_bp = Blueprint("auth", __name__)


def _db():
    return current_app.extensions["session_factory"]()


def _cfg():
    return current_app.config["APP_CONFIG"]


@auth_bp.get("/login")
def login_page():
    """Render the SOC login page."""
    csrf_token = get_or_create_csrf_token()
    return render_template("login.html", csrf_token=csrf_token)


@auth_bp.get("/api/auth/csrf")
def get_csrf():
    """Return a CSRF token bound to the current session."""
    return jsonify({"csrf_token": get_or_create_csrf_token()}), 200


@auth_bp.post("/api/auth/login")
def login():
    """Authenticate user with rate limiting, lockout, and session rotation."""
    cfg = _cfg()
    limiter = current_app.extensions["rate_limiter"]
    client_ip = request.remote_addr or "unknown"
    allowed, retry_after = limiter.is_allowed(
        f"login:{client_ip}",
        max_requests=cfg.login_rate_limit_max,
        window_seconds=cfg.rate_limit_window_seconds,
    )
    if not allowed:
        return (
            jsonify(
                {
                    "error": "Too many login attempts. Please wait before retrying.",
                    "retry_after": retry_after,
                }
            ),
            429,
        )

    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    with _db() as db:
        user, err = authenticate_user(
            db,
            username=username,
            password=password,
            ip_address=client_ip,
            user_agent=request.headers.get("User-Agent", ""),
            config=cfg,
        )
        if user is None:
            return jsonify({"error": err}), 401

        csrf_token = start_user_session(user, cfg)
        permissions = json.loads(user.role.permissions_json or "[]")
        return jsonify(
            {
                "message": "Login successful.",
                "csrf_token": csrf_token,
                "user": {
                    "id": user.id,
                    "username": user.username,
                    "email": user.email,
                    "role": user.role.name,
                    "permissions": permissions,
                },
            }
        ), 200


@auth_bp.post("/api/auth/logout")
@require_auth
def logout():
    """Terminate the current authenticated session."""
    user = g.current_user
    with _db() as db:
        db.add(
            LoginAudit(
                user_id=user["id"],
                username_attempted=user["username"],
                success=True,
                ip_address=(request.remote_addr or "")[:64],
                user_agent=request.headers.get("User-Agent", "")[:255],
                reason="logout",
            )
        )
        db.commit()
    flask_session.clear()
    return jsonify({"message": "Logged out."}), 200


@auth_bp.get("/api/auth/me")
@require_auth
def current_me():
    """Return the authenticated user's profile, role, and CSRF token."""
    return jsonify(
        {
            "user": g.current_user,
            "csrf_token": get_or_create_csrf_token(),
        }
    ), 200


@auth_bp.get("/api/admin/users")
@require_role("administrator")
def list_users():
    """List all users (Administrator only)."""
    with _db() as db:
        users = db.query(User).order_by(User.id.asc()).all()
        return jsonify(
            {
                "users": [
                    {
                        "id": u.id,
                        "username": u.username,
                        "email": u.email,
                        "role": u.role.name,
                        "is_active": u.is_active,
                        "failed_login_attempts": u.failed_login_attempts,
                        "locked_until": (
                            u.locked_until.isoformat() if u.locked_until else None
                        ),
                        "last_login_at": (
                            u.last_login_at.isoformat() if u.last_login_at else None
                        ),
                    }
                    for u in users
                ]
            }
        ), 200


@auth_bp.post("/api/admin/users")
@require_role("administrator")
def admin_create_user():
    """Create a user with an assigned RBAC role (Administrator only)."""
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", ""))
    email = str(payload.get("email", ""))
    password = str(payload.get("password", ""))
    role_name = str(payload.get("role", "viewer"))

    with _db() as db:
        try:
            user = create_user(db, username, email, password, role_name)
            return jsonify(
                {
                    "user": {
                        "id": user.id,
                        "username": user.username,
                        "email": user.email,
                        "role": user.role.name,
                        "is_active": user.is_active,
                    }
                }
            ), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400


@auth_bp.patch("/api/admin/users/<int:user_id>")
@require_role("administrator")
def admin_update_user(user_id: int):
    """Activate/deactivate, unlock, or change role of a user (Administrator only)."""
    payload = request.get_json(silent=True) or {}
    with _db() as db:
        user = db.get(User, user_id)
        if user is None:
            return jsonify({"error": "User not found."}), 404

        if "is_active" in payload:
            new_active = bool(payload["is_active"])
            if user.id == g.current_user["id"] and not new_active:
                return jsonify({"error": "Cannot deactivate your own account."}), 400
            user.is_active = new_active

        if payload.get("unlock") is True:
            user.locked_until = None
            user.failed_login_attempts = 0

        if "role" in payload:
            role_name = str(payload["role"]).strip().lower()
            role = db.query(Role).filter(Role.name == role_name).first()
            if role is None:
                return jsonify({"error": f"Invalid role '{role_name}'."}), 400
            user.role_id = role.id

        db.add(
            ActivityLog(
                level="INFO",
                module="auth_service",
                action="user_updated",
                details=f"Admin '{g.current_user['username']}' updated user '{user.username}'.",
            )
        )
        db.commit()
        return jsonify(
            {
                "user": {
                    "id": user.id,
                    "username": user.username,
                    "email": user.email,
                    "role": user.role.name,
                    "is_active": user.is_active,
                }
            }
        ), 200


@auth_bp.get("/api/admin/roles")
@require_role("administrator")
def list_roles():
    """List RBAC roles and their permissions (Administrator only)."""
    with _db() as db:
        roles = db.query(Role).order_by(Role.id.asc()).all()
        return jsonify(
            {
                "roles": [
                    {
                        "id": r.id,
                        "name": r.name,
                        "description": r.description,
                        "permissions": json.loads(r.permissions_json or "[]"),
                    }
                    for r in roles
                ]
            }
        ), 200


@auth_bp.get("/api/admin/login-audits")
@require_role("administrator")
def list_login_audits():
    """Return recent authentication audit events (Administrator only)."""
    with _db() as db:
        audits = (
            db.query(LoginAudit)
            .order_by(LoginAudit.created_at.desc())
            .limit(50)
            .all()
        )
        return jsonify(
            {
                "audits": [
                    {
                        "id": a.id,
                        "username_attempted": a.username_attempted,
                        "success": a.success,
                        "ip_address": a.ip_address,
                        "reason": a.reason,
                        "created_at": a.created_at.isoformat() if a.created_at else None,
                    }
                    for a in audits
                ]
            }
        ), 200
