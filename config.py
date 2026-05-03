"""
config.py — Application Configuration
======================================
All sensitive values should be overridden via environment variables in production.
"""

import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # ── Core Security ──────────────────────────────────────────────────────────
    # Generate a strong secret or load from env; never hard-code in production.
    SECRET_KEY = os.environ.get("FICS_SECRET_KEY") or secrets.token_hex(32)

    # ── Database ───────────────────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI = (
        os.environ.get("DATABASE_URL")
        or f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'fics.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # ── File Uploads ───────────────────────────────────────────────────────────
    # Store uploads OUTSIDE the web root to prevent direct URL access.
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # 100 MB hard limit

    # Allowed MIME types — whitelist approach (deny by default)
    ALLOWED_EXTENSIONS = {
        "txt", "log", "csv", "json", "xml", "pdf",
        "png", "jpg", "jpeg", "gif", "bmp", "tiff",
        "zip", "tar", "gz", "7z",
        "exe", "dll", "so", "bin", "dat",
        "py", "js", "html", "css", "sh", "bat",
        "docx", "xlsx", "pptx",
    }

    # ── Session ────────────────────────────────────────────────────────────────
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = 3600  # 1 hour

    # ── HMAC Signing (hash integrity) ──────────────────────────────────────────
    HASH_SIGNING_KEY = os.environ.get("FICS_SIGNING_KEY") or secrets.token_hex(32)
