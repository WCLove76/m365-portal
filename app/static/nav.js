// Tenant switcher: stay on the same section (users, security, ...) when jumping to another tenant.
document.querySelectorAll("[data-tenant-switcher]").forEach(sel => {
  sel.addEventListener("change", () => {
    if (!sel.value) return;
    const m = location.pathname.match(/^\/tenants\/\d+\/([a-z-]+)/);
    const keep = ["users", "message-trace", "security", "domains", "baseline", "settings", "data-check"];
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
    const el = document.getElementById(c.dataset.copy);
    if (el) navigator.clipboard.writeText(el.textContent).then(() => { c.textContent = "Copied"; });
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
