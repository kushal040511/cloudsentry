"""Access control for CloudSentry itself (a security tool must not be open to everyone).

viewer  : read dashboards and reports
analyst : + run scans, simulate drift, explore access, request fixes
admin   : + approve / apply fixes, apply least-privilege policies, undo, settings, reset
"""
from __future__ import annotations

from functools import wraps

from flask import current_app, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .models.db import User, db

ROLES = ["viewer", "analyst", "admin"]
DEMO_USERS = [("admin", "admin123", "admin"), ("analyst", "analyst123", "analyst"), ("viewer", "viewer123", "viewer")]


def seed_users():
    if User.query.count() == 0:
        for u, pw, role in DEMO_USERS:
            db.session.add(User(username=u, password_hash=generate_password_hash(pw), role=role))
        db.session.commit()


def check_login(username: str, password: str):
    u = User.query.filter_by(username=username).first()
    return u if u and check_password_hash(u.password_hash, password) else None


def current_user() -> dict | None:
    if not current_app.config.get("AUTH_ENABLED", True):
        return {"username": "local-admin", "role": "admin"}
    if "user" in session:
        return {"username": session["user"], "role": session["role"]}
    return None


def actor() -> str:
    u = current_user()
    return u["username"] if u else "anonymous"


def has_role(min_role: str) -> bool:
    u = current_user()
    return bool(u) and ROLES.index(u["role"]) >= ROLES.index(min_role)


def require(min_role: str = "viewer"):
    """API decorator: 401 if not logged in, 403 if the role is too low."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            u = current_user()
            if not u:
                return jsonify({"error": "Please sign in."}), 401
            if ROLES.index(u["role"]) < ROLES.index(min_role):
                return jsonify({"error": f"Your role ({u['role']}) cannot do this. Needs {min_role}."}), 403
            return fn(*a, **kw)
        return wrapper
    return deco


def login_page_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not current_user():
            return redirect(url_for("login", next=request.path))
        return fn(*a, **kw)
    return wrapper
