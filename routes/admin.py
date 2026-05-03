"""
routes/admin.py — Admin Blueprint
===================================
Admin-only views: audit logs, user management (view / lock / unlock / delete).
Every action is audit-logged. Non-admins receive 403.
"""

import logging
from flask import Blueprint, render_template, abort, request, redirect, url_for, flash
from flask_login import login_required, current_user
from models import db, User, ActivityLog, UploadedFile
from utils.audit import log_action

logger = logging.getLogger("FICS.admin")
admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def _require_admin():
    if not current_user.is_authenticated or current_user.role != "admin":
        abort(403)


@admin_bp.route("/logs")
@login_required
def audit_logs():
    _require_admin()
    page   = request.args.get("page", 1, type=int)
    action = request.args.get("action", "")
    search = request.args.get("q", "").strip()

    query = ActivityLog.query.order_by(ActivityLog.timestamp.desc())
    if action:
        query = query.filter(ActivityLog.action == action.upper())
    if search:
        query = query.filter(ActivityLog.detail.ilike(f"%{search}%"))

    logs    = query.paginate(page=page, per_page=50, error_out=False)
    actions = [a[0] for a in db.session.query(ActivityLog.action).distinct().all()]
    return render_template("admin_logs.html", logs=logs, actions=actions,
                           current_action=action, search=search)


@admin_bp.route("/users")
@login_required
def users():
    _require_admin()
    all_users = User.query.order_by(User.created_at.desc()).all()
    file_counts = {u.id: UploadedFile.query.filter_by(user_id=u.id).count() for u in all_users}
    return render_template("admin_users.html", users=all_users, file_counts=file_counts)


@admin_bp.route("/users/<int:user_id>/lock", methods=["POST"])
@login_required
def lock_user(user_id):
    _require_admin()
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You cannot lock your own account.", "danger")
        return redirect(url_for("admin.users"))
    user.is_active = False
    db.session.commit()
    log_action("USER_LOCKED", user_id=current_user.id,
               detail={"target_user": user.username, "target_id": user_id})
    flash(f"Account '{user.username}' has been locked.", "warning")
    return redirect(url_for("admin.users"))


@admin_bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@login_required
def unlock_user(user_id):
    _require_admin()
    user = User.query.get_or_404(user_id)
    user.is_active = True
    db.session.commit()
    log_action("USER_UNLOCKED", user_id=current_user.id,
               detail={"target_user": user.username, "target_id": user_id})
    flash(f"Account '{user.username}' has been unlocked.", "success")
    return redirect(url_for("admin.users"))


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
def delete_user(user_id):
    _require_admin()
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You cannot delete your own account.", "danger")
        return redirect(url_for("admin.users"))
    username = user.username
    db.session.delete(user)
    db.session.commit()
    log_action("USER_DELETED", user_id=current_user.id,
               detail={"deleted_username": username, "deleted_id": user_id})
    flash(f"Account '{username}' permanently deleted.", "success")
    return redirect(url_for("admin.users"))


@admin_bp.route("/users/<int:user_id>/change_role", methods=["POST"])
@login_required
def change_role(user_id):
    _require_admin()
    user     = User.query.get_or_404(user_id)
    new_role = request.form.get("role", "analyst")
    if new_role not in ("admin", "analyst", "viewer"):
        flash("Invalid role.", "danger")
        return redirect(url_for("admin.users"))
    if user.id == current_user.id and new_role != "admin":
        flash("You cannot demote yourself.", "danger")
        return redirect(url_for("admin.users"))
    old_role  = user.role
    user.role = new_role
    db.session.commit()
    log_action("USER_ROLE_CHANGED", user_id=current_user.id,
               detail={"target_user": user.username, "old_role": old_role, "new_role": new_role})
    flash(f"Role for '{user.username}' changed: {old_role} → {new_role}.", "success")
    return redirect(url_for("admin.users"))
