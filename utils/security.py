"""
utils/security.py — Security & Cryptographic Utilities
========================================================
Provides:
  • File hashing (MD5, SHA-1, SHA-256, SHA-512)
  • HMAC signing/verification of hash records
  • File type validation (magic bytes + extension whitelist)
  • Path traversal prevention
  • Secure filename generation
"""

import os
import hmac
import uuid
import hashlib
import logging
import mimetypes
from pathlib import Path
from datetime import datetime

logger = logging.getLogger("FICS.security")


# ─── Hashing ───────────────────────────────────────────────────────────────────

ALGORITHMS = {
    "md5":    hashlib.md5,
    "sha1":   hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}

CHUNK_SIZE = 65536  # 64 KB — memory-efficient streaming hash


def compute_file_hashes(filepath: str) -> dict[str, str]:
    """
    Stream the file in chunks and compute all four hashes simultaneously.
    Returns: {"md5": "...", "sha1": "...", "sha256": "...", "sha512": "..."}
    """
    hashers = {name: algo() for name, algo in ALGORITHMS.items()}

    try:
        with open(filepath, "rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):
                for h in hashers.values():
                    h.update(chunk)
    except OSError as e:
        logger.error("Failed to read file for hashing: %s — %s", filepath, e)
        raise

    return {name: h.hexdigest() for name, h in hashers.items()}


def sign_hash_record(file_id: int, algorithm: str, hash_value: str, key: str) -> str:
    """
    Generate an HMAC-SHA256 signature over (file_id|algorithm|hash_value).
    This lets us detect if a stored hash was tampered with in the database.
    """
    message = f"{file_id}|{algorithm}|{hash_value}".encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def verify_hash_record(file_id: int, algorithm: str, hash_value: str,
                       stored_sig: str, key: str) -> bool:
    """Verify that a stored hash record has not been tampered with."""
    expected = sign_hash_record(file_id, algorithm, hash_value, key)
    return hmac.compare_digest(expected, stored_sig)


# ─── File Validation ──────────────────────────────────────────────────────────

# Magic bytes for common dangerous file types we still want to allow but identify
MAGIC_MAP = {
    b"\x4d\x5a":                     "application/x-executable",   # PE (Windows EXE/DLL)
    b"\x7fELF":                       "application/x-elf",          # ELF (Linux binary)
    b"\x50\x4b\x03\x04":             "application/zip",
    b"\x89PNG\r\n\x1a\n":            "image/png",
    b"\xff\xd8\xff":                 "image/jpeg",
    b"GIF87a": "image/gif", b"GIF89a": "image/gif",
    b"%PDF":                         "application/pdf",
    b"{\n": "application/json", b"{": "application/json",
}


def detect_mime_type(filepath: str) -> str:
    """
    Detect MIME type from file magic bytes.
    Falls back to mimetypes.guess_type for unknown signatures.
    """
    try:
        with open(filepath, "rb") as f:
            header = f.read(16)
        for magic, mime in MAGIC_MAP.items():
            if header.startswith(magic):
                return mime
    except OSError:
        pass
    guessed, _ = mimetypes.guess_type(filepath)
    return guessed or "application/octet-stream"


def is_text_file(filepath: str, mime: str) -> bool:
    """Heuristic: check if file is text-based for diff rendering."""
    text_mimes = {"text/", "application/json", "application/xml",
                  "application/javascript", "application/x-sh"}
    if any(mime.startswith(t) for t in text_mimes):
        return True
    # Byte-sample heuristic: if < 5% non-printable bytes → likely text
    try:
        with open(filepath, "rb") as f:
            sample = f.read(8192)
        if not sample:
            return True
        non_printable = sum(1 for b in sample if b < 9 or (13 < b < 32))
        return (non_printable / len(sample)) < 0.05
    except OSError:
        return False


def secure_upload_path(upload_folder: str, original_name: str) -> tuple[str, str]:
    """
    Generate a safe storage path using a UUID filename.
    Preserves the original extension only if it's alphanumeric (prevents
    double-extension attacks like 'evil.php.jpg').
    Returns: (stored_filename, full_path)
    """
    ext = Path(original_name).suffix.lstrip(".").lower()
    if not ext.isalnum() or len(ext) > 10:
        ext = "bin"
    stored_name = f"{uuid.uuid4().hex}.{ext}"
    full_path = os.path.join(os.path.abspath(upload_folder), stored_name)
    return stored_name, full_path


def lock_file(filepath: str):
    """Make a file read-only to preserve integrity (Unix + Windows compatible)."""
    import stat
    current = os.stat(filepath).st_mode
    # Remove all write bits
    os.chmod(filepath, current & ~(stat.S_IWRITE | stat.S_IWGRP | stat.S_IWOTH))


def extract_file_metadata(filepath: str, original_name: str) -> dict:
    """Extract forensic metadata from a file."""
    stat = os.stat(filepath)
    return {
        "original_filename": original_name,
        "file_size":         stat.st_size,
        "file_size_human":   _human_size(stat.st_size),
        "created_at":        datetime.utcfromtimestamp(stat.st_ctime).isoformat(),
        "modified_at":       datetime.utcfromtimestamp(stat.st_mtime).isoformat(),
        "accessed_at":       datetime.utcfromtimestamp(stat.st_atime).isoformat(),
        "mime_type":         detect_mime_type(filepath),
        "extension":         Path(original_name).suffix.lstrip(".").lower(),
    }


def _human_size(size_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} PB"
