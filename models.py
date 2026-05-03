"""
models.py — SQLAlchemy ORM Models
===================================
Defines all database tables:
  • User          — registered users with roles
  • UploadedFile  — metadata for each uploaded file
  • FileHash      — cryptographic hashes (HMAC-signed for tamper detection)
  • ActivityLog   — immutable forensic audit trail
"""

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin

db = SQLAlchemy()


# ─── User ──────────────────────────────────────────────────────────────────────
class User(UserMixin, db.Model):
    """
    Authenticated user account.
    Passwords stored as bcrypt hashes — never plaintext.
    Role: 'admin' | 'analyst' | 'viewer'
    """
    __tablename__ = "users"

    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(64),  unique=True, nullable=False, index=True)
    email         = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(128), nullable=False)
    role          = db.Column(db.String(16),  nullable=False, default="analyst")
    is_active     = db.Column(db.Boolean,     default=True)
    created_at    = db.Column(db.DateTime,    default=datetime.utcnow)
    last_login    = db.Column(db.DateTime,    nullable=True)

    # Relationships
    files  = db.relationship("UploadedFile", backref="owner",   lazy="dynamic")
    logs   = db.relationship("ActivityLog",  backref="actor",   lazy="dynamic")

    def __repr__(self):
        return f"<User {self.username} [{self.role}]>"


# ─── UploadedFile ──────────────────────────────────────────────────────────────
class UploadedFile(db.Model):
    """
    Record for each file uploaded to the system.
    'stored_filename' is a UUID-based name to prevent path traversal and overwrites.
    Files are stored read-only after upload.
    """
    __tablename__ = "uploaded_files"

    id                = db.Column(db.Integer,    primary_key=True)
    user_id           = db.Column(db.Integer,    db.ForeignKey("users.id"), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename   = db.Column(db.String(255), nullable=False, unique=True)
    file_size         = db.Column(db.BigInteger,  nullable=False)
    mime_type         = db.Column(db.String(128),  nullable=True)
    file_extension    = db.Column(db.String(16),   nullable=True)
    upload_ip         = db.Column(db.String(45),   nullable=True)   # IPv6-ready
    uploaded_at       = db.Column(db.DateTime,     default=datetime.utcnow)

    # File timestamps extracted at upload time
    file_created_at   = db.Column(db.DateTime, nullable=True)
    file_modified_at  = db.Column(db.DateTime, nullable=True)
    file_accessed_at  = db.Column(db.DateTime, nullable=True)

    # Relationships
    hashes = db.relationship("FileHash",    backref="file", lazy="dynamic",
                             cascade="all, delete-orphan")

    def __repr__(self):
        return f"<UploadedFile {self.original_filename}>"


# ─── FileHash ──────────────────────────────────────────────────────────────────
class FileHash(db.Model):
    """
    Cryptographic hashes for a file.
    'signature' is an HMAC-SHA256 of (file_id + algorithm + hash_value)
    computed with the server's HASH_SIGNING_KEY, providing tamper evidence
    if the DB row is modified out-of-band.
    """
    __tablename__ = "file_hashes"

    id          = db.Column(db.Integer,    primary_key=True)
    file_id     = db.Column(db.Integer,    db.ForeignKey("uploaded_files.id"), nullable=False)
    algorithm   = db.Column(db.String(16), nullable=False)   # md5, sha1, sha256, sha512
    hash_value  = db.Column(db.String(128), nullable=False)
    signature   = db.Column(db.String(64),  nullable=False)  # HMAC integrity seal
    computed_at = db.Column(db.DateTime,    default=datetime.utcnow)

    __table_args__ = (
        db.UniqueConstraint("file_id", "algorithm", name="uq_file_algo"),
    )

    def __repr__(self):
        return f"<FileHash {self.algorithm}={self.hash_value[:16]}…>"


# ─── ActivityLog ───────────────────────────────────────────────────────────────
class ActivityLog(db.Model):
    """
    Append-only forensic audit log.
    Every significant action is recorded here.
    Actions: LOGIN, LOGOUT, UPLOAD, HASH_GENERATED, COMPARE, REPORT_EXPORT, REGISTER
    """
    __tablename__ = "activity_logs"

    id          = db.Column(db.Integer,    primary_key=True)
    user_id     = db.Column(db.Integer,    db.ForeignKey("users.id"), nullable=True)
    action      = db.Column(db.String(32), nullable=False, index=True)
    detail      = db.Column(db.Text,       nullable=True)    # JSON or plain text
    ip_address  = db.Column(db.String(45), nullable=True)
    user_agent  = db.Column(db.String(256), nullable=True)
    timestamp   = db.Column(db.DateTime,   default=datetime.utcnow, index=True)
    success     = db.Column(db.Boolean,    default=True)

    def __repr__(self):
        return f"<Log {self.action} by user_id={self.user_id} at {self.timestamp}>"
