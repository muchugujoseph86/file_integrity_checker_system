"""
routes/files.py — File Upload, Hashing & Comparison Blueprint
==============================================================
Security controls:
  • Extension + MIME whitelist validation
  • UUID-based stored filenames (no path traversal)
  • Files locked read-only after upload
  • HMAC-signed hash records
"""

import os
import json
import tempfile
import logging
from datetime import datetime
from pathlib import Path
from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, current_app, abort, jsonify, send_file,
                   session, Response)
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

from models import db, UploadedFile, FileHash, User
from utils.security import (
    compute_file_hashes, sign_hash_record, verify_hash_record,
    secure_upload_path, lock_file, extract_file_metadata,
    detect_mime_type, is_text_file
)
from utils.diff import text_diff, binary_diff
from utils.audit import log_action

logger = logging.getLogger("FICS.files")
files_bp = Blueprint("files", __name__)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _allowed_file(filename: str) -> bool:
    ext = Path(filename).suffix.lstrip(".").lower()
    return ext in current_app.config["ALLOWED_EXTENSIONS"]


def _get_file_or_403(file_id: int) -> UploadedFile:
    """Return file record; enforce ownership unless user is admin."""
    f = UploadedFile.query.get_or_404(file_id)
    if current_user.role != "admin" and f.user_id != current_user.id:
        abort(403)
    return f


# ─── Dashboard ────────────────────────────────────────────────────────────────

@files_bp.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "admin":
        files = UploadedFile.query.order_by(UploadedFile.uploaded_at.desc()).limit(50).all()
    else:
        files = (UploadedFile.query
                 .filter_by(user_id=current_user.id)
                 .order_by(UploadedFile.uploaded_at.desc())
                 .limit(50).all())
    return render_template("dashboard.html", files=files)


# ─── Upload ───────────────────────────────────────────────────────────────────

@files_bp.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        if "file" not in request.files:
            flash("No file part in request.", "danger")
            return redirect(request.url)

        uploaded = request.files["file"]
        if not uploaded.filename:
            flash("No file selected.", "danger")
            return redirect(request.url)

        # ── Security: validate extension ──────────────────────────────────
        if not _allowed_file(uploaded.filename):
            flash("File type not permitted.", "danger")
            log_action("UPLOAD_REJECTED", user_id=current_user.id,
                       detail={"filename": uploaded.filename, "reason": "extension"},
                       success=False)
            return redirect(request.url)

        # ── Save to protected upload folder ───────────────────────────────
        original_name = secure_filename(uploaded.filename)
        stored_name, full_path = secure_upload_path(
            current_app.config["UPLOAD_FOLDER"], original_name
        )

        os.makedirs(current_app.config["UPLOAD_FOLDER"], exist_ok=True)
        uploaded.save(full_path)

        # ── Security: lock file read-only ─────────────────────────────────
        try:
            lock_file(full_path)
        except OSError as e:
            logger.warning("Could not lock file %s: %s", full_path, e)

        # ── Extract metadata ──────────────────────────────────────────────
        meta     = extract_file_metadata(full_path, original_name)
        mime     = detect_mime_type(full_path)
        stat_obj = os.stat(full_path)

        # ── Persist file record ────────────────────────────────────────────
        file_record = UploadedFile(
            user_id           = current_user.id,
            original_filename = original_name,
            stored_filename   = stored_name,
            file_size         = stat_obj.st_size,
            mime_type         = mime,
            file_extension    = Path(original_name).suffix.lstrip(".").lower(),
            upload_ip         = request.remote_addr,
            uploaded_at       = datetime.utcnow(),
            file_created_at   = datetime.utcfromtimestamp(stat_obj.st_ctime),
            file_modified_at  = datetime.utcfromtimestamp(stat_obj.st_mtime),
            file_accessed_at  = datetime.utcfromtimestamp(stat_obj.st_atime),
        )
        db.session.add(file_record)
        db.session.flush()   # obtain file_record.id before commit

        # ── Compute & store hashes ────────────────────────────────────────
        hashes = compute_file_hashes(full_path)
        signing_key = current_app.config["HASH_SIGNING_KEY"]

        for algo, value in hashes.items():
            sig = sign_hash_record(file_record.id, algo, value, signing_key)
            fh  = FileHash(
                file_id    = file_record.id,
                algorithm  = algo,
                hash_value = value,
                signature  = sig,
            )
            db.session.add(fh)

        db.session.commit()

        log_action("UPLOAD", user_id=current_user.id,
                   detail={"filename": original_name, "file_id": file_record.id,
                            "size": stat_obj.st_size})
        log_action("HASH_GENERATED", user_id=current_user.id,
                   detail={"file_id": file_record.id, "algorithms": list(hashes.keys())})

        flash(f"File '{original_name}' uploaded and hashed successfully.", "success")
        return redirect(url_for("files.file_detail", file_id=file_record.id))

    return render_template("upload.html")


# ─── File Detail ──────────────────────────────────────────────────────────────

@files_bp.route("/file/<int:file_id>")
@login_required
def file_detail(file_id):
    file_record = _get_file_or_403(file_id)
    hashes      = FileHash.query.filter_by(file_id=file_id).all()

    # Verify HMAC signatures and flag any tampered records
    signing_key = current_app.config["HASH_SIGNING_KEY"]
    hash_data   = []
    for h in hashes:
        valid = verify_hash_record(h.file_id, h.algorithm, h.hash_value,
                                   h.signature, signing_key)
        hash_data.append({
            "algorithm": h.algorithm.upper(),
            "value":     h.hash_value,
            "valid":     valid,
        })

    return render_template("file_detail.html", file=file_record, hashes=hash_data)


# ─── Compare ──────────────────────────────────────────────────────────────────

@files_bp.route("/compare/<int:file_id>", methods=["GET", "POST"])
@login_required
def compare(file_id):
    original = _get_file_or_403(file_id)
    result   = None

    if request.method == "POST":
        if "compare_file" not in request.files:
            flash("No comparison file uploaded.", "danger")
            return redirect(request.url)

        comp_file = request.files["compare_file"]
        if not comp_file.filename:
            flash("No file selected.", "danger")
            return redirect(request.url)

        # Save comparison file to a temp location (never persisted to DB)
        suffix = Path(secure_filename(comp_file.filename)).suffix
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            comp_file.save(tmp.name)
            tmp_path = tmp.name

        try:
            # Compute hashes for comparison file
            comp_hashes = compute_file_hashes(tmp_path)

            # Retrieve original hashes from DB
            orig_hashes = {
                h.algorithm: h.hash_value
                for h in FileHash.query.filter_by(file_id=original.id).all()
            }

            # Build comparison table
            hash_comparison = []
            files_identical = True
            for algo in ("md5", "sha1", "sha256", "sha512"):
                orig_val = orig_hashes.get(algo, "N/A")
                comp_val = comp_hashes.get(algo, "N/A")
                match    = orig_val == comp_val
                if not match:
                    files_identical = False
                hash_comparison.append({
                    "algorithm": algo.upper(),
                    "original":  orig_val,
                    "comparison": comp_val,
                    "match":     match,
                })

            # Compute line/byte diff
            orig_path = os.path.join(current_app.config["UPLOAD_FOLDER"],
                                     original.stored_filename)
            mime      = detect_mime_type(orig_path)
            is_text   = is_text_file(orig_path, mime)

            diff_result = (
                text_diff(orig_path, tmp_path)
                if is_text
                else binary_diff(orig_path, tmp_path)
            )

            result = {
                "identical":      files_identical,
                "hash_comparison": hash_comparison,
                "diff":           diff_result,
                "comp_filename":  secure_filename(comp_file.filename),
                "comp_meta":      extract_file_metadata(tmp_path, comp_file.filename),
            }

            log_action("COMPARE", user_id=current_user.id,
                       detail={"file_id": file_id, "identical": files_identical,
                                "comp_filename": comp_file.filename})

        finally:
            # Always clean up temp file
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    orig_meta  = extract_file_metadata(
        os.path.join(current_app.config["UPLOAD_FOLDER"], original.stored_filename),
        original.original_filename
    )
    orig_hashes = {h.algorithm: h.hash_value
                   for h in FileHash.query.filter_by(file_id=original.id).all()}

    return render_template("compare.html",
                           original=original,
                           orig_meta=orig_meta,
                           orig_hashes=orig_hashes,
                           result=result)


# ─── Report Export (JSON) ─────────────────────────────────────────────────────

@files_bp.route("/file/<int:file_id>/report.json")
@login_required
def export_report(file_id):
    file_record = _get_file_or_403(file_id)
    hashes      = FileHash.query.filter_by(file_id=file_id).all()
    signing_key = current_app.config["HASH_SIGNING_KEY"]

    report = {
        "report_type":  "FICS Forensic File Report",
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "generated_by": current_user.username,
        "file": {
            "id":               file_record.id,
            "original_filename": file_record.original_filename,
            "file_size":        file_record.file_size,
            "mime_type":        file_record.mime_type,
            "uploaded_at":      file_record.uploaded_at.isoformat() + "Z",
            "upload_ip":        file_record.upload_ip,
        },
        "hashes": [
            {
                "algorithm": h.algorithm,
                "value":     h.hash_value,
                "integrity": "VALID" if verify_hash_record(
                    h.file_id, h.algorithm, h.hash_value, h.signature, signing_key
                ) else "TAMPERED",
            }
            for h in hashes
        ],
    }

    log_action("REPORT_EXPORT", user_id=current_user.id,
               detail={"file_id": file_id, "format": "json"})

    return Response(
        json.dumps(report, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=fics_report_{file_id}.json"}
    )


# ─── Compare PDF Report ───────────────────────────────────────────────────────

@files_bp.route("/compare/<int:file_id>/report.pdf", methods=["POST"])
@login_required
def export_compare_pdf(file_id):
    """
    Re-run comparison on two uploaded files and stream a PDF report.
    Accepts the comparison file as a multipart POST, identical to /compare.
    """
    original = _get_file_or_403(file_id)

    if "compare_file" not in request.files or not request.files["compare_file"].filename:
        flash("No comparison file provided for PDF report.", "danger")
        return redirect(url_for("files.compare", file_id=file_id))

    comp_file = request.files["compare_file"]
    suffix    = Path(secure_filename(comp_file.filename)).suffix

    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        comp_file.save(tmp.name)
        tmp_path = tmp.name

    try:
        comp_hashes = compute_file_hashes(tmp_path)
        orig_hashes = {h.algorithm: h.hash_value
                       for h in FileHash.query.filter_by(file_id=original.id).all()}

        hash_comparison = []
        identical = True
        for algo in ("md5", "sha1", "sha256", "sha512"):
            ov = orig_hashes.get(algo, "N/A")
            cv = comp_hashes.get(algo, "N/A")
            match = ov == cv
            if not match:
                identical = False
            hash_comparison.append({"algorithm": algo.upper(),
                                     "original": ov, "comparison": cv, "match": match})

        orig_path   = os.path.join(current_app.config["UPLOAD_FOLDER"], original.stored_filename)
        mime        = detect_mime_type(orig_path)
        is_txt      = is_text_file(orig_path, mime)
        diff_result = text_diff(orig_path, tmp_path) if is_txt else binary_diff(orig_path, tmp_path)

        orig_meta   = extract_file_metadata(orig_path, original.original_filename)
        comp_meta   = extract_file_metadata(tmp_path, comp_file.filename)

        from utils.pdf_report import generate_comparison_pdf
        pdf_bytes = generate_comparison_pdf(
            original_file    = original,
            orig_hashes      = orig_hashes,
            orig_meta        = orig_meta,
            comp_filename    = secure_filename(comp_file.filename),
            comp_meta        = comp_meta,
            hash_comparison  = hash_comparison,
            diff_result      = diff_result,
            generated_by     = current_user.username,
            identical        = identical,
        )

        log_action("REPORT_EXPORT", user_id=current_user.id,
                   detail={"file_id": file_id, "format": "pdf",
                            "comp_filename": comp_file.filename})

        safe_name = original.original_filename.replace(" ", "_")
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition":
                    f"attachment; filename=fics_forensic_report_{file_id}_{safe_name}.pdf"
            }
        )

    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
