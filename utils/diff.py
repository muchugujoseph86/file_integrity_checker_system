"""
utils/diff.py — File Comparison and Change Detection
======================================================
Provides:
  • Text diff — line-by-line with character-level inline highlighting,
    page segmentation (50 lines/page), and % changed metric
  • Binary diff — byte-level with hex dump and text representation
  • Performance-optimised for large files via chunked reading
"""

import os
import difflib
import html
import logging
import math

logger = logging.getLogger("FICS.diff")

CHUNK_SIZE          = 65536   # 64 KB for binary comparison
HEX_WIDTH           = 16      # bytes per hex dump row
MAX_TEXT_DIFF_LINES = 8000    # cap to prevent UI overload
MAX_BINARY_DIFFS    = 500     # cap number of reported byte offsets
LINES_PER_PAGE      = 50      # lines per "page" in the page navigator


# ─── Character-level inline diff ─────────────────────────────────────────────

def _inline_char_diff(old_line: str, new_line: str) -> tuple[str, str]:
    """
    Returns HTML-safe strings for (old_line, new_line) with <mark class="ch-del">
    and <mark class="ch-add"> spans wrapping the differing character runs.
    """
    sm = difflib.SequenceMatcher(None, old_line, new_line, autojunk=False)
    old_out, new_out = [], []

    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        old_chunk = html.escape(old_line[i1:i2])
        new_chunk = html.escape(new_line[j1:j2])
        if tag == "equal":
            old_out.append(old_chunk)
            new_out.append(new_chunk)
        elif tag == "replace":
            old_out.append(f'<mark class="ch-del">{old_chunk}</mark>')
            new_out.append(f'<mark class="ch-add">{new_chunk}</mark>')
        elif tag == "delete":
            old_out.append(f'<mark class="ch-del">{old_chunk}</mark>')
        elif tag == "insert":
            new_out.append(f'<mark class="ch-add">{new_chunk}</mark>')

    return "".join(old_out), "".join(new_out)


# ─── Text Diff ────────────────────────────────────────────────────────────────

def text_diff(path_a: str, path_b: str) -> dict:
    """
    Enhanced forensic text diff:
      • Line-by-line comparison
      • Character-level inline highlighting
      • Extracted "changes" list (for forensic reporting)
      • Pagination
      • Stats (% changed, etc.)
    """

    try:
        with open(path_a, "r", encoding="utf-8", errors="replace") as f:
            lines_a = f.readlines()
        with open(path_b, "r", encoding="utf-8", errors="replace") as f:
            lines_b = f.readlines()
    except OSError as e:
        logger.error("text_diff read error: %s", e)
        return {"error": str(e), "lines": [], "pages": [], "changes": [], "stats": {}}

    # ── Unified diff (raw view) ───────────────────────────────────────────────
    unified = list(difflib.unified_diff(
        lines_a, lines_b,
        fromfile="Original",
        tofile="Comparison",
        lineterm=""
    ))

    matcher = difflib.SequenceMatcher(None, lines_a, lines_b, autojunk=False)

    structured = []
    changes = []   # 🔥 NEW forensic change list

    total_added = 0
    total_removed = 0
    total_changed = 0

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():

        # ── EQUAL ───────────────────────────────────────────────────────────
        if tag == "equal":
            for offset, line in enumerate(lines_a[i1:i2]):
                structured.append({
                    "type": "equal",
                    "line_a": i1 + offset + 1,
                    "line_b": j1 + offset + 1,
                    "html_a": html.escape(line.rstrip("\n")),
                    "html_b": html.escape(line.rstrip("\n")),
                    "content": line.rstrip("\n"),
                })

        # ── REPLACE (MODIFIED TEXT) ─────────────────────────────────────────
        elif tag == "replace":
            old_lines = [l.rstrip("\n") for l in lines_a[i1:i2]]
            new_lines = [l.rstrip("\n") for l in lines_b[j1:j2]]

            pair_count = min(len(old_lines), len(new_lines))
            total_changed += max(len(old_lines), len(new_lines))

            for k in range(pair_count):
                h_old, h_new = _inline_char_diff(old_lines[k], new_lines[k])

                structured.append({
                    "type": "replace",
                    "line_a": i1 + k + 1,
                    "line_b": j1 + k + 1,
                    "html_a": h_old,
                    "html_b": h_new,
                    "content_a": old_lines[k],
                    "content_b": new_lines[k],
                })

                # 🔥 ADD FORENSIC CHANGE RECORD
                changes.append({
                    "type": "modified",
                    "line_a": i1 + k + 1,
                    "line_b": j1 + k + 1,
                    "original": old_lines[k],
                    "modified": new_lines[k],
                })

            # Remaining removed lines
            for k in range(pair_count, len(old_lines)):
                total_removed += 1
                structured.append({
                    "type": "removed",
                    "line_a": i1 + k + 1,
                    "line_b": None,
                    "html_a": f'<mark class="ch-del">{html.escape(old_lines[k])}</mark>',
                    "html_b": "",
                    "content": old_lines[k],
                })

                changes.append({
                    "type": "removed",
                    "line_a": i1 + k + 1,
                    "original": old_lines[k],
                })

            # Remaining added lines
            for k in range(pair_count, len(new_lines)):
                total_added += 1
                structured.append({
                    "type": "added",
                    "line_a": None,
                    "line_b": j1 + k + 1,
                    "html_a": "",
                    "html_b": f'<mark class="ch-add">{html.escape(new_lines[k])}</mark>',
                    "content": new_lines[k],
                })

                changes.append({
                    "type": "added",
                    "line_b": j1 + k + 1,
                    "modified": new_lines[k],
                })

        # ── DELETE ──────────────────────────────────────────────────────────
        elif tag == "delete":
            total_removed += i2 - i1

            for offset, line in enumerate(lines_a[i1:i2]):
                text = line.rstrip("\n")

                structured.append({
                    "type": "removed",
                    "line_a": i1 + offset + 1,
                    "line_b": None,
                    "html_a": f'<mark class="ch-del">{html.escape(text)}</mark>',
                    "html_b": "",
                    "content": text,
                })

                changes.append({
                    "type": "removed",
                    "line_a": i1 + offset + 1,
                    "original": text,
                })

        # ── INSERT ──────────────────────────────────────────────────────────
        elif tag == "insert":
            total_added += j2 - j1

            for offset, line in enumerate(lines_b[j1:j2]):
                text = line.rstrip("\n")

                structured.append({
                    "type": "added",
                    "line_a": None,
                    "line_b": j1 + offset + 1,
                    "html_a": "",
                    "html_b": f'<mark class="ch-add">{html.escape(text)}</mark>',
                    "content": text,
                })

                changes.append({
                    "type": "added",
                    "line_b": j1 + offset + 1,
                    "modified": text,
                })

    # ── Truncate if too large ────────────────────────────────────────────────
    truncated = len(structured) > MAX_TEXT_DIFF_LINES
    if truncated:
        structured = structured[:MAX_TEXT_DIFF_LINES]

    # ── Pagination ──────────────────────────────────────────────────────────
    pages = []
    total_pages = math.ceil(len(structured) / LINES_PER_PAGE) if structured else 1

    for pg in range(total_pages):
        chunk = structured[pg * LINES_PER_PAGE:(pg + 1) * LINES_PER_PAGE]
        changed_count = sum(1 for r in chunk if r["type"] != "equal")

        pages.append({
            "page_number": pg + 1,
            "start_index": pg * LINES_PER_PAGE,
            "end_index": min((pg + 1) * LINES_PER_PAGE, len(structured)),
            "changed_lines": changed_count,
            "has_changes": changed_count > 0,
        })

    # ── Stats ───────────────────────────────────────────────────────────────
    total_original_lines = max(len(lines_a), 1)
    lines_changed = total_added + total_removed + total_changed

    pct_changed = round(min(lines_changed / total_original_lines * 100, 100), 1)

    return {
        "type": "text",
        "lines": structured,
        "pages": pages,
        "changes": changes,   # 🔥 NEW OUTPUT
        "unified": "\n".join(unified[:2000]),
        "stats": {
            "total_lines_a": len(lines_a),
            "total_lines_b": len(lines_b),
            "added": total_added,
            "removed": total_removed,
            "changed": total_changed,
            "pct_changed": pct_changed,
            "total_pages": total_pages,
            "pages_with_changes": sum(1 for p in pages if p["has_changes"]),
            "identical": lines_changed == 0,
        },
        "truncated": truncated,
    }

    # ── Build structured diff with inline char highlights ─────────────────────
    matcher = difflib.SequenceMatcher(None, lines_a, lines_b, autojunk=False)
    structured = []
    total_added = total_removed = total_changed = 0

    # We pair up "replace" blocks so we can do char-level diff inside them
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset, line in enumerate(lines_a[i1:i2]):
                structured.append({
                    "type":      "equal",
                    "line_a":    i1 + offset + 1,
                    "line_b":    j1 + offset + 1,
                    "html_a":    html.escape(line.rstrip("\n")),
                    "html_b":    html.escape(line.rstrip("\n")),
                    "content":   line.rstrip("\n"),
                })

        elif tag == "replace":
            # Pair up lines for char-level diff; unpaired lines get full highlights
            old_lines = [l.rstrip("\n") for l in lines_a[i1:i2]]
            new_lines = [l.rstrip("\n") for l in lines_b[j1:j2]]
            pair_count = min(len(old_lines), len(new_lines))
            total_changed += max(len(old_lines), len(new_lines))

            for k in range(pair_count):
                h_old, h_new = _inline_char_diff(old_lines[k], new_lines[k])
                structured.append({
                    "type":   "replace",
                    "line_a": i1 + k + 1,
                    "line_b": j1 + k + 1,
                    "html_a": h_old,
                    "html_b": h_new,
                    "content_a": old_lines[k],
                    "content_b": new_lines[k],
                })
            # Unpaired removed lines
            for k in range(pair_count, len(old_lines)):
                total_removed += 1
                structured.append({
                    "type":   "removed",
                    "line_a": i1 + k + 1,
                    "line_b": None,
                    "html_a": f'<mark class="ch-del">{html.escape(old_lines[k])}</mark>',
                    "html_b": "",
                    "content": old_lines[k],
                })
            # Unpaired added lines
            for k in range(pair_count, len(new_lines)):
                total_added += 1
                structured.append({
                    "type":   "added",
                    "line_a": None,
                    "line_b": j1 + k + 1,
                    "html_a": "",
                    "html_b": f'<mark class="ch-add">{html.escape(new_lines[k])}</mark>',
                    "content": new_lines[k],
                })

        elif tag == "delete":
            total_removed += i2 - i1
            for offset, line in enumerate(lines_a[i1:i2]):
                structured.append({
                    "type":   "removed",
                    "line_a": i1 + offset + 1,
                    "line_b": None,
                    "html_a": f'<mark class="ch-del">{html.escape(line.rstrip(chr(10)))}</mark>',
                    "html_b": "",
                    "content": line.rstrip("\n"),
                })

        elif tag == "insert":
            total_added += j2 - j1
            for offset, line in enumerate(lines_b[j1:j2]):
                structured.append({
                    "type":   "added",
                    "line_a": None,
                    "line_b": j1 + offset + 1,
                    "html_a": "",
                    "html_b": f'<mark class="ch-add">{html.escape(line.rstrip(chr(10)))}</mark>',
                    "content": line.rstrip("\n"),
                })

    # Truncate if enormous
    truncated = len(structured) > MAX_TEXT_DIFF_LINES
    if truncated:
        structured = structured[:MAX_TEXT_DIFF_LINES]

    # ── Page segmentation ─────────────────────────────────────────────────────
    # A "page" here is a logical block of LINES_PER_PAGE diff rows.
    # We track how many changed rows are on each page so the navigator
    # can highlight pages that contain differences.
    pages = []
    total_pages = math.ceil(len(structured) / LINES_PER_PAGE) if structured else 1
    for pg in range(total_pages):
        chunk = structured[pg * LINES_PER_PAGE:(pg + 1) * LINES_PER_PAGE]
        changed_count = sum(1 for r in chunk if r["type"] != "equal")
        pages.append({
            "page_number":   pg + 1,
            "start_index":   pg * LINES_PER_PAGE,
            "end_index":     min((pg + 1) * LINES_PER_PAGE, len(structured)),
            "changed_lines": changed_count,
            "has_changes":   changed_count > 0,
        })

    # ── Percentage changed ────────────────────────────────────────────────────
    # Expressed as fraction of original lines that were touched
    total_original_lines = max(len(lines_a), 1)
    lines_changed = total_added + total_removed + total_changed
    pct_changed = round(min(lines_changed / total_original_lines * 100, 100), 1)

    # Character-level % changed (more granular)
    orig_chars  = sum(len(l) for l in lines_a)
    total_chars = max(orig_chars, 1)
    changed_chars = sum(
        abs(len(r.get("content_a", r.get("content", ""))) -
            len(r.get("content_b", r.get("content", ""))))
        for r in structured if r["type"] != "equal"
    )
    pct_chars_changed = round(min(changed_chars / total_chars * 100, 100), 1)

    return {
        "type":    "text",
        "lines":   structured,
        "pages":   pages,
        "unified": "\n".join(unified[:2000]),
        "stats": {
            "total_lines_a":      len(lines_a),
            "total_lines_b":      len(lines_b),
            "added":              total_added,
            "removed":            total_removed,
            "changed":            total_changed,
            "pct_changed":        pct_changed,
            "pct_chars_changed":  pct_chars_changed,
            "total_pages":        total_pages,
            "pages_with_changes": sum(1 for p in pages if p["has_changes"]),
            "identical":          lines_changed == 0,
        },
        "truncated": truncated,
    }
    
    return {
    "type": "text",
    "lines": structured,
    "pages": pages,
    "changes": changes,
    "unified": "\n".join(unified[:2000]),
    "stats": {
        "total_lines_a": len(lines_a),
        "total_lines_b": len(lines_b),
        "added": total_added,
        "removed": total_removed,
        "changed": total_changed,
        "pct_changed": pct_changed,
        "total_pages": total_pages,
        "pages_with_changes": sum(1 for p in pages if p["has_changes"]),
        "identical": lines_changed == 0,
    },
    "truncated": truncated,
}


# ─── Binary Diff ─────────────────────────────────────────────────────────────

def binary_diff(path_a: str, path_b: str) -> dict:
    """
    Byte-level comparison of two binary files.
    Reports offsets, hex values, and printable text context.
    Also computes percentage of bytes changed.
    """
    size_a = os.path.getsize(path_a)
    size_b = os.path.getsize(path_b)
    differences = []
    byte_offset  = 0
    total_diff   = 0

    try:
        with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
            while True:
                chunk_a = fa.read(CHUNK_SIZE)
                chunk_b = fb.read(CHUNK_SIZE)
                if not chunk_a and not chunk_b:
                    break
                max_len = max(len(chunk_a), len(chunk_b))
                ca = chunk_a.ljust(max_len, b"\x00")
                cb = chunk_b.ljust(max_len, b"\x00")
                for i in range(max_len):
                    ba = ca[i]
                    bb = cb[i]
                    if ba != bb:
                        total_diff += 1
                        if len(differences) < MAX_BINARY_DIFFS:
                            # Include surrounding text context (up to 8 bytes each side)
                            ctx_start = max(0, byte_offset + i - 8)
                            ctx = ca[max(0, i-8):i+9]
                            printable = "".join(chr(b) if 32 <= b < 127 else "." for b in ctx)
                            differences.append({
                                "offset":      byte_offset + i,
                                "offset_hex":  f"0x{(byte_offset + i):08X}",
                                "original":    f"{ba:02X}",
                                "comparison":  f"{bb:02X}",
                                "orig_char":   chr(ba) if 32 <= ba < 127 else ".",
                                "comp_char":   chr(bb) if 32 <= bb < 127 else ".",
                                "context_text": printable,
                            })
                byte_offset += max_len
    except OSError as e:
        logger.error("binary_diff read error: %s", e)
        return {"error": str(e), "differences": [], "stats": {}}

    hex_dump = _build_hex_dump_region(path_a, path_b, differences)

    # % bytes changed relative to original
    pct_changed = round(min(total_diff / max(size_a, 1) * 100, 100), 2)

    return {
        "type":        "binary",
        "differences": differences,
        "hex_dump":    hex_dump,
        "stats": {
            "size_a":             size_a,
            "size_b":             size_b,
            "total_diff_bytes":   total_diff,
            "pct_changed":        pct_changed,
            "identical":          total_diff == 0 and size_a == size_b,
            "size_changed":       size_a != size_b,
            "truncated":          total_diff > MAX_BINARY_DIFFS,
        },
    }


def _build_hex_dump_region(path_a: str, path_b: str,
                           diffs: list, context: int = 64) -> list:
    """Build a side-by-side hex dump for the region around the first difference."""
    if not diffs:
        return []
    first_offset = diffs[0]["offset"]
    start  = max(0, first_offset - context)
    length = context * 6

    def read_region(path):
        try:
            with open(path, "rb") as f:
                f.seek(start); return f.read(length)
        except OSError:
            return b""

    data_a = read_region(path_a)
    data_b = read_region(path_b)
    rows   = []
    diff_offsets = {d["offset"] for d in diffs}

    for row_i in range(0, max(len(data_a), len(data_b)), HEX_WIDTH):
        row_a   = data_a[row_i:row_i + HEX_WIDTH]
        row_b   = data_b[row_i:row_i + HEX_WIDTH]
        abs_off = start + row_i
        hex_a   = " ".join(f"{b:02X}" for b in row_a)
        hex_b   = " ".join(f"{b:02X}" for b in row_b)
        ascii_a = "".join(chr(b) if 32 <= b < 127 else "." for b in row_a)
        ascii_b = "".join(chr(b) if 32 <= b < 127 else "." for b in row_b)
        has_diff = any((abs_off + i) in diff_offsets for i in range(HEX_WIDTH))
        rows.append({
            "offset": f"0x{abs_off:08X}", "hex_a": hex_a, "hex_b": hex_b,
            "ascii_a": ascii_a, "ascii_b": ascii_b, "has_diff": has_diff,
        })
    return rows
