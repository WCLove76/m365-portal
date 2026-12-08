// Tenant switcher: stay on the same section (users, security, ...) when jumping to another tenant.
document.querySelectorAll("[data-tenant-switcher]").forEach(sel => {
  sel.addEventListener("change", () => {
    if (!sel.value) return;
    const m = location.pathname.match(/^\/tenants\/\d+\/([a-z-]+)/);
    const keep = ["users", "message-trace", "security", "settings", "data-check"];
    const section = m && keep.includes(m[1]) ? m[1] : "users";
    location.href = "/tenants/" + sel.value + "/" + section;
  });
});
// Close dropdown menus when clicking elsewhere.
document.addEventListener("click", e => {
  document.querySelectorAll("details.menu[open]").forEach(d => { if (!d.contains(e.target)) d.open = false; });
});
