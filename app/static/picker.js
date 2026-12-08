document.querySelectorAll("[data-picker]").forEach(p => {
  const search = p.querySelector("[data-picker-search]");
  const only = p.querySelector("[data-picker-only]");
  const count = p.querySelector("[data-picker-count]");
  const items = [...p.querySelectorAll(".pick")];
  function update() {
    const q = (search.value || "").toLowerCase();
    let n = 0;
    items.forEach(el => {
      const cb = el.querySelector("input");
      if (cb.checked) n++;
      el.classList.toggle("on", cb.checked);
      el.hidden = (q && !el.dataset.name.includes(q)) || (only.checked && !cb.checked);
    });
    p.querySelectorAll(".picker-section").forEach(s => {
      s.hidden = ![...s.querySelectorAll(".pick")].some(el => !el.hidden);
    });
    count.textContent = n + " selected";
  }
  p.addEventListener("input", update);
  p.addEventListener("change", update);
  update();
});
