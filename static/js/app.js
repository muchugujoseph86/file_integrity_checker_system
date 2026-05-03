/**
 * FICS — app.js
 * Client-side utilities: clock, sidebar toggle, copy-to-clipboard,
 * drag-and-drop upload zone, diff tab switching.
 * XSS note: never use innerHTML with untrusted data.
 */

// ─── Clock ────────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById("topbarClock");
  if (!el) return;
  const now = new Date();
  el.textContent = now.toUTCString().replace("GMT", "UTC");
}
setInterval(updateClock, 1000);
updateClock();

// ─── Sidebar Toggle ───────────────────────────────────────────────
const toggleBtn = document.getElementById("sidebarToggle");
const sidebar   = document.getElementById("sidebar");
if (toggleBtn && sidebar) {
  toggleBtn.addEventListener("click", () => {
    sidebar.classList.toggle("open");
  });
  // Close on outside click (mobile)
  document.addEventListener("click", (e) => {
    if (window.innerWidth <= 768 &&
        !sidebar.contains(e.target) &&
        !toggleBtn.contains(e.target)) {
      sidebar.classList.remove("open");
    }
  });
}

// ─── Flash auto-dismiss ───────────────────────────────────────────
document.querySelectorAll(".flash").forEach(el => {
  setTimeout(() => {
    el.style.transition = "opacity 0.4s";
    el.style.opacity = "0";
    setTimeout(() => el.remove(), 400);
  }, 6000);
});

// ─── Copy to Clipboard ────────────────────────────────────────────
document.addEventListener("click", (e) => {
  const btn = e.target.closest(".hash-copy");
  if (!btn) return;
  const row = btn.closest(".hash-row");
  const val = row?.querySelector(".hash-value")?.textContent?.trim();
  if (!val) return;
  navigator.clipboard.writeText(val).then(() => {
    const icon = btn.querySelector("i");
    if (icon) {
      icon.className = "fa-solid fa-check";
      btn.style.color = "var(--green)";
      setTimeout(() => {
        icon.className = "fa-regular fa-copy";
        btn.style.color = "";
      }, 1500);
    }
  }).catch(() => {});
});

// ─── Upload Zone Drag & Drop ──────────────────────────────────────
document.querySelectorAll(".upload-zone").forEach(zone => {
  const input   = zone.querySelector("input[type='file']");
  const nameEl  = zone.querySelector(".upload-file-name");

  if (input) {
    input.addEventListener("change", () => {
      const file = input.files[0];
      if (file && nameEl) {
        nameEl.textContent = `📎 ${file.name} (${formatBytes(file.size)})`;
        nameEl.style.display = "block";
      }
    });
  }

  zone.addEventListener("dragover",  (e) => { e.preventDefault(); zone.classList.add("drag-over"); });
  zone.addEventListener("dragleave", ()  => { zone.classList.remove("drag-over"); });
  zone.addEventListener("drop",      (e) => {
    e.preventDefault();
    zone.classList.remove("drag-over");
    if (input && e.dataTransfer.files.length) {
      input.files = e.dataTransfer.files;
      const file = input.files[0];
      if (file && nameEl) {
        nameEl.textContent = `📎 ${file.name} (${formatBytes(file.size)})`;
        nameEl.style.display = "block";
      }
    }
  });
});

// ─── Diff Tabs ────────────────────────────────────────────────────
document.querySelectorAll(".diff-tab").forEach(tab => {
  tab.addEventListener("click", () => {
    const group = tab.dataset.group || "diff";
    document.querySelectorAll(`.diff-tab[data-group="${group}"]`).forEach(t => t.classList.remove("active"));
    document.querySelectorAll(`.diff-panel[data-group="${group}"]`).forEach(p => p.classList.remove("active"));
    tab.classList.add("active");
    const target = document.getElementById(tab.dataset.target);
    if (target) target.classList.add("active");
  });
});

// ─── Helpers ──────────────────────────────────────────────────────
function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024, sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return (bytes / Math.pow(k, i)).toFixed(1) + " " + sizes[i];
}
