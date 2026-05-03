"""
utils/audit.py — Forensic Audit Logger
=======================================
Records every significant user action to the ActivityLog table.
Designed to be called from any route without tight coupling.
"""

import json
import logging
from datetime import datetime
from flask import request

logger = logging.getLogger("FICS.audit")


def log_action(action: str, user_id=None, detail=None, success: bool = True):
    """
    Append an immutable audit record to the activity_logs table.

    Parameters
    ----------
    action   : str   — Action code, e.g. "LOGIN", "UPLOAD", "COMPARE"
    user_id  : int   — FK to users table (None for anonymous actions)
    detail   : any   — Serialisable context (dict / str / None)
    success  : bool  — Whether the action succeeded
    """
    # Import here to avoid circular imports at module load time
    from models import db, ActivityLog

    ip  = _get_ip()
    ua  = request.headers.get("User-Agent", "")[:256] if request else ""

    if isinstance(detail, dict):
        detail = json.dumps(detail, default=str)

    entry = ActivityLog(
        user_id    = user_id,
        action     = action,
        detail     = detail,
        ip_address = ip,
        user_agent = ua,
        timestamp  = datetime.utcnow(),
        success    = success,
    )

    try:
        db.session.add(entry)
        db.session.commit()
    except Exception as e:
        logger.error("Failed to write audit log: %s", e)
        db.session.rollback()


def _get_ip() -> str:
    """
    Extract real client IP.
    Respects X-Forwarded-For if present (reverse proxy setups).
    """
    if request:
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()[:45]
        return (request.remote_addr or "")[:45]
    return ""
