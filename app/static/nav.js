// Tenant switcher: stay on the same section (users, security, ...) when jumping to another tenant.
document.querySelectorAll("[data-tenant-switcher]").forEach(sel => {
  sel.addEventListener("change", () => {
    if (!sel.value) return;
    const m = location.pathname.match(/^\/tenants\/\d+\/([a-z-]+)/);
    const keep = ["users", "message-trace", "security", "domains", "settings", "data-check"];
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
