"""Authentication, RBAC, password hashing, CSRF, rate limiting, and session security."""

from __future__ import annotations

import json
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable

from flask import current_app, g, jsonify, request, session as flask_session
from sqlalchemy.orm import Session
from werkzeug.security import check_password_hash, generate_password_hash

from app.models.database import ActivityLog, LoginAudit, Role, User
from config.settings import AppConfig


ROLE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "administrator": (
        "manage_users",
        "manage_roles",
        "configure_system",
        "manage_models",
        "upload_pcap",
        "analyze_traffic",
        "view_flows",
        "investigate_alerts",
        "update_alerts",
        "generate_reports",
        "view_reports",
        "verify_audit",
        "view_dashboard",
    ),
    "security_analyst": (
        "upload_pcap",
        "analyze_traffic",
        "view_flows",
        "investigate_alerts",
        "update_alerts",
        "generate_reports",
        "view_reports",
        "verify_audit",
        "view_dashboard",
    ),
    "viewer": (
        "view_dashboard",
        "view_flows",
        "investigate_alerts",
        "view_reports",
        "verify_audit",
    ),
}

ROLE_DESCRIPTIONS: dict[str, str] = {
    "administrator": "Full platform administration, user/role management, ML models, and SOC operations.",
    "security_analyst": "Traffic analysis, alert triage, investigation notes, audit verification, and reporting.",
    "viewer": "Read-only SOC dashboard, flow summaries, alert viewing, and report downloads.",
}


def hash_password(password: str) -> str:
    """Hash a password using Argon2id if available, otherwise scrypt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    try:
        from argon2 import PasswordHasher  # type: ignore

        return PasswordHasher().hash(password)
    except ImportError:
        return generate_password_hash(password, method="scrypt")


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against an Argon2id or scrypt/pbkdf2 hash."""
    if not password or not stored_hash:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            from argon2 import PasswordHasher  # type: ignore

            return bool(PasswordHasher().verify(stored_hash, password))
        except Exception:
            return False
    return check_password_hash(stored_hash, password)


class SlidingWindowRateLimiter:
    """Thread-safe-enough in-memory per-IP/endpoint sliding-window rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def is_allowed(
        self,
        key: str,
        max_requests: int,
        window_seconds: int,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        bucket = self._buckets[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= max_requests:
            retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
            return False, retry_after

        bucket.append(now)
        return True, 0


def seed_roles_and_default_admin(
    session: Session,
    config: AppConfig,
) -> None:
    """Ensure the three standard RBAC roles and an initial admin account exist."""
    role_map: dict[str, Role] = {}
    for role_name, perms in ROLE_PERMISSIONS.items():
        role = session.query(Role).filter(Role.name == role_name).first()
        if role is None:
            role = Role(
                name=role_name,
                description=ROLE_DESCRIPTIONS[role_name],
                permissions_json=json.dumps(list(perms)),
            )
            session.add(role)
            session.flush()
        else:
            role.permissions_json = json.dumps(list(perms))
        role_map[role_name] = role

    if session.query(User).count() == 0:
        admin_user = User(
            username=config.default_admin_username,
            email=f"{config.default_admin_username}@localhost.local",
            password_hash=hash_password(config.default_admin_password),
            role_id=role_map["administrator"].id,
            is_active=True,
        )
        session.add(admin_user)
        session.add(
            ActivityLog(
                level="INFO",
                module="auth_service",
                action="seed_default_admin",
                details=f"Seeded initial administrator '{config.default_admin_username}'.",
            )
        )

    session.commit()


def create_user(
    session: Session,
    username: str,
    email: str,
    password: str,
    role_name: str,
) -> User:
    """Create a new RBAC user (administrator action only)."""
    clean_username = username.strip()
    clean_email = email.strip().lower()
    clean_role = role_name.strip().lower()

    if not clean_username or len(clean_username) < 3:
        raise ValueError("Username must be at least 3 characters.")
    if "@" not in clean_email:
        raise ValueError("A valid email address is required.")
    if clean_role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unsupported role '{role_name}'.")

    if session.query(User).filter(User.username == clean_username).first():
        raise ValueError(f"Username '{clean_username}' already exists.")
    if session.query(User).filter(User.email == clean_email).first():
        raise ValueError(f"Email '{clean_email}' already exists.")

    role = session.query(Role).filter(Role.name == clean_role).first()
    if role is None:
        raise RuntimeError(f"Role '{clean_role}' not seeded in database.")

    user = User(
        username=clean_username,
        email=clean_email,
        password_hash=hash_password(password),
        role_id=role.id,
        is_active=True,
    )
    session.add(user)
    session.add(
        ActivityLog(
            level="INFO",
            module="auth_service",
            action="user_created",
            details=f"Created user '{clean_username}' with role '{clean_role}'.",
        )
    )
    session.commit()
    return user


def authenticate_user(
    session: Session,
    username: str,
    password: str,
    ip_address: str,
    user_agent: str,
    config: AppConfig,
) -> tuple[User | None, str | None]:
    """
    Validate credentials, enforce account lockout & active status, and log audit.
    """
    clean_user = (username or "").strip()
    now = datetime.now(timezone.utc)
    user = session.query(User).filter(User.username == clean_user).first()

    if user is None:
        session.add(
            LoginAudit(
                user_id=None,
                username_attempted=clean_user,
                success=False,
                ip_address=ip_address[:64],
                user_agent=user_agent[:255],
                reason="unknown_username",
            )
        )
        session.commit()
        return None, "Invalid username or password."

    if not user.is_active:
        session.add(
            LoginAudit(
                user_id=user.id,
                username_attempted=clean_user,
                success=False,
                ip_address=ip_address[:64],
                user_agent=user_agent[:255],
                reason="account_inactive",
            )
        )
        session.commit()
        return None, "Account is deactivated. Contact an administrator."

    if user.locked_until is not None:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            session.add(
                LoginAudit(
                    user_id=user.id,
                    username_attempted=clean_user,
                    success=False,
                    ip_address=ip_address[:64],
                    user_agent=user_agent[:255],
                    reason="account_locked",
                )
            )
            session.commit()
            return None, "Account temporarily locked due to repeated failed logins."
        user.locked_until = None
        user.failed_login_attempts = 0

    if not verify_password(password, user.password_hash):
        user.failed_login_attempts += 1
        reason = "invalid_password"
        if user.failed_login_attempts >= config.max_failed_logins:
            user.locked_until = now + timedelta(seconds=config.lockout_seconds)
            reason = "lockout_triggered"
            session.add(
                ActivityLog(
                    level="WARNING",
                    module="auth_service",
                    action="account_locked",
                    details=f"User '{user.username}' locked for {config.lockout_seconds}s.",
                )
            )

        session.add(
            LoginAudit(
                user_id=user.id,
                username_attempted=clean_user,
                success=False,
                ip_address=ip_address[:64],
                user_agent=user_agent[:255],
                reason=reason,
            )
        )
        session.commit()
        if reason == "lockout_triggered":
            return None, "Account temporarily locked due to repeated failed logins."
        return None, "Invalid username or password."

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    session.add(
        LoginAudit(
            user_id=user.id,
            username_attempted=clean_user,
            success=True,
            ip_address=ip_address[:64],
            user_agent=user_agent[:255],
            reason="login_success",
        )
    )
    session.commit()
    return user, None


def get_or_create_csrf_token() -> str:
    """Return the session's CSRF token, creating one if absent."""
    token = flask_session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        flask_session["csrf_token"] = token
    return token


def start_user_session(user: User, config: AppConfig) -> str:
    """Rotate session state (preventing session fixation) and populate user claims."""
    flask_session.clear()
    now_ts = time.time()
    csrf_token = secrets.token_urlsafe(32)
    flask_session["user_id"] = user.id
    flask_session["username"] = user.username
    flask_session["role"] = user.role.name
    flask_session["csrf_token"] = csrf_token
    flask_session["issued_at"] = now_ts
    flask_session["expires_at"] = now_ts + config.session_ttl_seconds
    flask_session.permanent = True
    return csrf_token


def load_current_user() -> dict[str, Any] | None:
    """Load current authenticated user & validate session expiration."""
    user_id = flask_session.get("user_id")
    if not user_id:
        return None

    expires_at = flask_session.get("expires_at", 0)
    if time.time() > float(expires_at):
        flask_session.clear()
        return None

    session_factory = current_app.extensions["session_factory"]
    with session_factory() as db:
        user = db.get(User, int(user_id))
        if user is None or not user.is_active:
            flask_session.clear()
            return None
        permissions = json.loads(user.role.permissions_json or "[]")
        return {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role.name,
            "permissions": permissions,
            "expires_at": expires_at,
        }


def require_auth(fn: Callable) -> Callable:
    """Require an authenticated, non-expired user session."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = getattr(g, "current_user", None)
        if user is None:
            return jsonify({"error": "Authentication required."}), 401
        return fn(*args, **kwargs)

    return wrapper


def require_permission(permission: str) -> Callable:
    """Enforce backend RBAC permission check."""

    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if user is None:
                return jsonify({"error": "Authentication required."}), 401
            if permission not in user.get("permissions", []):
                return jsonify(
                    {
                        "error": f"Forbidden: missing required permission '{permission}'."
                    }
                ), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def require_role(*roles: str) -> Callable:
    """Enforce backend RBAC role check."""
    allowed = {r.lower() for r in roles}

    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if user is None:
                return jsonify({"error": "Authentication required."}), 401
            if user.get("role", "").lower() not in allowed:
                return jsonify({"error": "Forbidden: insufficient role privileges."}), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator
