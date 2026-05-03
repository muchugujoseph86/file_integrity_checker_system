"""
routes/api.py — JSON API Blueprint
=====================================
Lightweight REST endpoints for AJAX calls from the frontend.
"""

from flask import Blueprint, jsonify, abort
from flask_login import login_required, current_user
from models import UploadedFile, FileHash, ActivityLog

api_bp = Blueprint("api", __name__)


@api_bp.route("/file/<int:file_id>/hashes")
@login_required
def get_hashes(file_id):
    f = UploadedFile.query.get_or_404(file_id)
    if current_user.role != "admin" and f.user_id != current_user.id:
        abort(403)
    hashes = FileHash.query.filter_by(file_id=file_id).all()
    return jsonify({
        "file_id": file_id,
        "hashes": [{"algorithm": h.algorithm, "value": h.hash_value} for h in hashes]
    })


@api_bp.route("/stats")
@login_required
def stats():
    if current_user.role != "admin":
        abort(403)
    return jsonify({
        "total_files": UploadedFile.query.count(),
        "total_users": 0,
        "total_logs":  ActivityLog.query.count(),
    })
