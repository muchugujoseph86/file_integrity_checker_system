"""
File Integrity Checking System - Main Application
==================================================
A secure forensic-grade file integrity verification system.
Built with Flask, SQLAlchemy, and bcrypt for production security.
"""

import os
import sys
import logging
from datetime import datetime
from flask import Flask
from flask_login import LoginManager
from models import db, User
from config import Config

# ─── Logging Setup ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("fics_app.log")
    ]
)
logger = logging.getLogger("FICS")


def create_app(config_class=Config):
    """Application factory — creates and configures the Flask app."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # ── Extensions ────────────────────────────────────────────────────────────
    db.init_app(app)

    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access this page."
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    # ── Blueprints ─────────────────────────────────────────────────────────────
    from routes.auth import auth_bp
    from routes.files import files_bp
    from routes.admin import admin_bp
    from routes.api import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    # ── Database Init ──────────────────────────────────────────────────────────
    with app.app_context():
        db.create_all()
        _seed_admin(app)

    # ── Security Headers ───────────────────────────────────────────────────────
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
            "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        )
        return response

    logger.info("FICS application initialized successfully.")
    return app


def _seed_admin(app):
    """Create default admin user if none exists."""
    from models import User
    import bcrypt
    admin = User.query.filter_by(role="admin").first()
    if not admin:
        pw_hash = bcrypt.hashpw(b"Admin@1234!", bcrypt.gensalt()).decode()
        admin = User(
            username="admin",
            email="admin@fics.local",
            password_hash=pw_hash,
            role="admin",
            created_at=datetime.utcnow()
        )
        db.session.add(admin)
        db.session.commit()
        logger.info("Default admin account created: admin / Admin@1234!")


if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=5000, debug=False)
