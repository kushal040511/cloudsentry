/* CloudSentry motion helpers: number count-up, scroll reveal, button ripple.
   Purely visual - it never changes data or calls the API. Does nothing when
   the OS asks for reduced motion. */
(function () {
  "use strict";
  if (window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  document.documentElement.classList.add("motion-ready");

  const ease = t => 1 - Math.pow(1 - t, 3);

  /* ---- count-up for KPI numbers (animates only the leading number text) */
  function countUp(el) {
    if (el.dataset.counted) return;
    el.dataset.counted = "1";
    const node = el.firstChild;
    if (!node || node.nodeType !== 3) return;
    const m = node.textContent.trim().match(/^(\d+(?:\.\d+)?)(.*)$/);
    if (!m) return;
    const target = parseFloat(m[1]), rest = m[2], dec = (m[1].split(".")[1] || "").length;
    if (target === 0) return;
    const dur = Math.min(1200, 500 + target * 12), t0 = performance.now();
    function frame(now) {
      const p = Math.min(1, (now - t0) / dur);
      node.textContent = (target * ease(p)).toFixed(dec) + rest;
      if (p < 1) requestAnimationFrame(frame);
    }
    node.textContent = (0).toFixed(dec) + rest;
    requestAnimationFrame(frame);
  }

  /* ---- reveal blocks as they scroll into view */
  const REVEAL = ".panel, .chain, .table-wrap, .graph-wrap, .path-card, .compliance-fw, .foot-cols > div, .site-foot .foot-note, .impact";
  const io = "IntersectionObserver" in window ? new IntersectionObserver(entries => {
    entries.forEach(e => {
      if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
    });
  }, { rootMargin: "0px 0px -20px 0px", threshold: 0 }) : null;

  function prepare(root) {
    if (!(root instanceof Element)) return;
    const els = root.matches(REVEAL) ? [root] : [];
    els.push(...root.querySelectorAll(REVEAL));
    els.forEach(el => {
      if (el.classList.contains("reveal") || el.closest(".drawer, .scan-modal")) return;
      if (!io) return;
      el.classList.add("reveal");
      io.observe(el);
    });
    const kpis = root.matches(".kpi-value") ? [root] : [...root.querySelectorAll(".kpi-value")];
    kpis.forEach(k => {
      if (k.closest("[hidden]")) { k.dataset.wait = "1"; return; }   // count when its view is shown
      countUp(k);
    });
  }

  /* views are shown by toggling [hidden]: count the numbers that were waiting */
  function onShow() {
    document.querySelectorAll('.kpi-value[data-wait="1"]').forEach(k => {
      if (!k.closest("[hidden]")) { delete k.dataset.wait; countUp(k); }
    });
  }

  new MutationObserver(muts => {
    let shown = false;
    muts.forEach(m => {
      if (m.type === "attributes") { if (!m.target.hidden) shown = true; return; }
      m.addedNodes.forEach(prepare);
    });
    if (shown) onShow();
  }).observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["hidden"] });

  document.addEventListener("DOMContentLoaded", () => prepare(document.body));
  if (document.readyState !== "loading") prepare(document.body);

  /* ---- ripple where the button is pressed */
  document.addEventListener("pointerdown", e => {
    const b = e.target.closest(".btn");
    if (!b || b.disabled) return;
    const r = b.getBoundingClientRect(), s = document.createElement("span");
    s.className = "ripple";
    s.style.left = `${e.clientX - r.left}px`;
    s.style.top = `${e.clientY - r.top}px`;
    b.appendChild(s);
    setTimeout(() => s.remove(), 650);
  });
})();
