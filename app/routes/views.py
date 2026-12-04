"""Frontend view routes."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, url_for

from app.services.auth_service import get_or_create_csrf_token


views_bp = Blueprint("views", __name__)


@views_bp.get("/")
def index():
    """Render the main SOC Dashboard shell for authenticated users."""
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("auth.login_page"))
    return render_template(
        "index.html",
        csrf_token=get_or_create_csrf_token(),
        current_user=g.current_user,
    )
