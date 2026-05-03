"""
routes/auth.py — Authentication Blueprint
==========================================
Handles: register, login, logout
Security: bcrypt hashing, brute-force logging, session management
"""

import bcrypt
import logging
from datetime import datetime
from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, session)
from flask_login import login_user, logout_user, login_required, current_user
from models import db, User
from utils.audit import log_action

logger = logging.getLogger("FICS.auth")
auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Basic input sanitisation — SQLAlchemy parameterised query prevents SQLi
        if not username or not password:
            flash("Username and password are required.", "danger")
            log_action("LOGIN_ATTEMPT", detail={"username": username, "reason": "missing_fields"}, success=False)
            return render_template("login.html")

        user = User.query.filter_by(username=username).first()

        if user and user.is_active and bcrypt.checkpw(password.encode(), user.password_hash.encode()):
            login_user(user, remember=False)
            user.last_login = datetime.utcnow()
            db.session.commit()
            log_action("LOGIN", user_id=user.id, detail={"username": username})
            return redirect(url_for("files.dashboard"))
        else:
            flash("Invalid credentials.", "danger")
            log_action("LOGIN_FAILED", detail={"username": username}, success=False)

    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")

        # ── Validation ─────────────────────────────────────────────────────
        errors = []
        if not username or len(username) < 3:
            errors.append("Username must be at least 3 characters.")
        if not email or "@" not in email:
            errors.append("Valid email is required.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        if User.query.filter_by(username=username).first():
            errors.append("Username already taken.")
        if User.query.filter_by(email=email).first():
            errors.append("Email already registered.")

        if errors:
            for e in errors:
                flash(e, "danger")
            log_action("REGISTER_FAILED", detail={"username": username, "errors": errors}, success=False)
            return render_template("register.html")

        # ── Create user ────────────────────────────────────────────────────
        pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
        user = User(
            username      = username,
            email         = email,
            password_hash = pw_hash,
            role          = "analyst",
            created_at    = datetime.utcnow()
        )
        db.session.add(user)
        db.session.commit()

        log_action("REGISTER", user_id=user.id, detail={"username": username, "email": email})
        flash("Account created! Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth_bp.route("/logout")
@login_required
def logout():
    log_action("LOGOUT", user_id=current_user.id)
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
