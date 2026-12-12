// Tenant switcher: stay on the same section (users, security, ...) when jumping to another tenant.
document.querySelectorAll("[data-tenant-switcher]").forEach(sel => {
  sel.addEventListener("change", () => {
    if (!sel.value) return;
    const m = location.pathname.match(/^\/tenants\/\d+\/([a-z-]+)/);
    const keep = ["users", "message-trace", "security", "domains", "sharing", "baseline", "report", "settings", "data-check"];
    const section = m && keep.includes(m[1]) ? m[1] : "users";
    location.href = "/tenants/" + sel.value + "/" + section;
  });
});
// Close dropdown menus when clicking elsewhere.
document.addEventListener("click", e => {
  document.querySelectorAll("details.menu[open]").forEach(d => { if (!d.contains(e.target)) d.open = false; });
});
// "3h ago" style times
document.querySelectorAll("time[data-ago]").forEach(t => {
  const d = new Date(t.getAttribute("datetime"));
  if (isNaN(d)) return;
  const m = Math.round((Date.now() - d) / 60000);
  t.title = d.toLocaleString();
  t.textContent = m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago";
});
document.querySelectorAll("time[data-local]").forEach(t => {
  const d = new Date(t.getAttribute("datetime"));
  if (!isNaN(d)) t.textContent = d.toLocaleString([], {month: "short", day: "numeric", hour: "numeric", minute: "2-digit"});
});
document.querySelectorAll(".kinds label.pick input").forEach(cb =>
  cb.addEventListener("change", () => cb.closest("label").classList.toggle("on", cb.checked)));
// Confirmations, busy buttons, copy and show/hide, without inline handlers (so the CSP can forbid inline script).
document.addEventListener("click", e => {
  const b = e.target.closest("button[data-confirm]");
  if (b && !confirm(b.dataset.confirm)) { e.preventDefault(); e.stopImmediatePropagation(); return; }
  const c = e.target.closest("[data-copy]");
  if (c) {
    // data-copy names an element id to copy from, or is itself the text to copy
    const el = document.getElementById(c.dataset.copy);
    const text = el ? el.textContent : c.dataset.copy;
    navigator.clipboard.writeText(text).then(() => { c.textContent = "Copied"; });
  }
}, true);
document.addEventListener("submit", e => {
  const f = e.target;
  if (f.dataset.confirm && !confirm(f.dataset.confirm)) { e.preventDefault(); return; }
  if (f.dataset.busy) {
    const b = f.querySelector("button");
    if (b) { b.textContent = f.dataset.busy; setTimeout(() => { b.disabled = true; }, 0); }
  }
});
document.addEventListener("change", e => {
  const t = e.target.closest("[data-toggle-hidden]");
  if (t) { const el = document.getElementById(t.dataset.toggleHidden); if (el) el.hidden = !t.checked; }
});
// Loading indicator: if a page takes more than a moment (live Microsoft data), show a bar and a spinner.
(() => {
  const box = document.getElementById("loading");
  if (!box) return;
  let timer;
  const show = () => { clearTimeout(timer); timer = setTimeout(() => { box.hidden = false; }, 250); };
  document.addEventListener("click", e => {
    const a = e.target.closest("a[href]");
    if (!a || e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || a.target || a.hasAttribute("download")) return;
    const url = new URL(a.href, location.href);
    if (url.origin !== location.origin || url.hash && url.pathname === location.pathname || url.pathname.endsWith(".csv")) return;
    show();
  });
  document.addEventListener("submit", e => { setTimeout(() => { if (!e.defaultPrevented && !e.target.target) show(); }, 0); });
  document.addEventListener("change", e => { if (e.target.matches("[data-tenant-switcher]") && e.target.value) show(); });
  window.addEventListener("pageshow", () => { clearTimeout(timer); box.hidden = true; });
})();

// Print / Save as PDF buttons (no inline handlers under the CSP)
document.addEventListener("click", e => {
  if (e.target.closest("[data-print]")) { e.preventDefault(); window.print(); }
});
