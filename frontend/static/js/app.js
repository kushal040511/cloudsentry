(() => {
  "use strict";

  /* ================= helpers ================= */
  const SEVERITIES = ["critical", "high", "medium", "low"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
  const CLOUD_LABEL = { aws: "AWS", azure: "Azure", any: "AWS + Azure" };
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
  const bySeverity = (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const fmtTime = iso => iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";
  const fmtDate = iso => iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "";
  function ago(iso) {
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (s < 45) return "just now";
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return fmtDate(iso);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, { headers: { "Content-Type": "application/json" }, cache: "no-store", ...opts });
    let body = null;
    try { body = await res.json(); } catch { /* not json */ }
    if (res.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname + location.hash); throw new Error("Please sign in."); }
    if (!res.ok) throw new Error((body && body.error) || `Request failed (${res.status})`);
    return body;
  }

  const S = { result: null, history: [], audit: [], rules: [], status: null, findingsById: {}, pathsById: {}, me: null };
  const ROLES = ["viewer", "analyst", "admin"];
  const can = role => !!S.me && ROLES.indexOf(S.me.role) >= ROLES.indexOf(role);

  function setResult(r) {
    S.result = r;
    S.findingsById = Object.fromEntries(r.findings.map(f => [f.id, f]));
    S.pathsById = Object.fromEntries(r.attackPaths.map(p => [p.id, p]));
  }

  const KIND = {
    external: { label: "Entry point", icon: '<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12"/>' },
    user: { label: "Identity", icon: '<circle cx="8" cy="5.5" r="2.8"/><path d="M2.5 14c.8-3 3-4.4 5.5-4.4s4.7 1.4 5.5 4.4"/>' },
    role: { label: "Role", icon: '<circle cx="5.5" cy="8" r="3"/><path d="M8.5 8H14M12 8v2.5M14 8v2"/>' },
    compute: { label: "Compute", icon: '<rect x="3" y="3" width="10" height="10" rx="1.5"/><path d="M6 1v2M10 1v2M6 13v2M10 13v2M1 6h2M1 10h2M13 6h2M13 10h2"/>' },
    data: { label: "Data", icon: '<ellipse cx="8" cy="4" rx="5.5" ry="2"/><path d="M2.5 4v8c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2V4M2.5 8c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2"/>' }
  };

  /* ================= banner ================= */
  function banner(kind, html) {
    const b = $("#banner");
    b.className = `banner banner-${kind}`;
    b.innerHTML = `<div>${html}</div><button type="button" class="icon-btn" aria-label="Dismiss"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M5 5l10 10M15 5 5 15"/></svg></button>`;
    b.hidden = false;
    $("button", b).onclick = () => { b.hidden = true; };
    b.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  function deltaHtml(delta, lead) {
    if (!delta) return esc(lead);
    const d = delta.scoreAfter - delta.scoreBefore;
    let h = `<strong>${esc(lead)}</strong> Posture ${delta.scoreBefore} → <b>${delta.scoreAfter}</b>`;
    h += d ? ` (${d > 0 ? "+" : ""}${d}).` : ".";
    h += ` Attack paths ${delta.pathsBefore} → <b>${delta.pathsAfter}</b>.`;
    const list = (title, items) => items && items.length ? `<div class="delta-list"><span>${title}</span><ul>${items.map(i => `<li>${esc(i)}</li>`).join("")}</ul></div>` : "";
    h += list("Closed paths", delta.closedPaths) + list("Resolved findings", delta.resolvedFindings)
      + list("New attack paths", delta.newPaths) + list("New findings", delta.newFindings);
    return h;
  }

  /* ================= attack path chain ================= */
  function renderChain(path, animate = false) {
    const last = path.nodes.length - 1;
    let i = 0;
    const parts = path.nodes.map((n, idx) => {
      const k = KIND[n.kind] || KIND.user;
      const cls = idx === 0 ? "is-origin" : idx === last ? "is-target" : "";
      let html = "";
      if (idx > 0) {
        const e = path.edges[idx - 1];
        const chips = e.findings.map(fid => {
          const f = S.findingsById[fid];
          return f ? `<button type="button" data-finding="${fid}" title="${esc(f.title)}">${esc(f.rule)}</button>` : "";
        }).join("");
        html += `<div class="chain-link" style="--i:${i++}">
          <div class="wire"></div>
          <span class="edge-label">${esc(e.label)}</span>
          ${chips ? `<span class="chips">${chips}</span>` : ""}
        </div>`;
      }
      html += `<div class="chain-node ${cls}" style="--i:${i++}">
        <span class="kind"><svg viewBox="0 0 16 16" aria-hidden="true">${k.icon}</svg>${k.label}${n.provider ? ` · ${CLOUD_LABEL[n.provider] || ""}` : ""}</span>
        <span class="label">${esc(n.label)}</span>
        <span class="detail">${esc(n.detail)}</span>
      </div>`;
      return html;
    });
    return `<div class="chain sev-${path.severity}${animate ? " animate" : ""}" role="group" aria-label="${esc(path.summary)}">${parts.join("")}</div>`;
  }

  /* ================= overview ================= */
  function sparkline(hist) {
    if (hist.length < 2) return `<p class="panel-note">Run more scans to see the trend.</p>`;
    const W = 420, H = 90, P = 8;
    const xs = i => P + i * (W - 2 * P) / (hist.length - 1);
    const ys = v => H - P - (v / 100) * (H - 2 * P);
    const pts = hist.map((h, i) => `${xs(i).toFixed(1)},${ys(h.score).toFixed(1)}`).join(" ");
    const dots = hist.map((h, i) => `<circle cx="${xs(i).toFixed(1)}" cy="${ys(h.score).toFixed(1)}" r="3.2"><title>${esc(fmtTime(h.startedAt))}: ${h.score}/100 · ${esc(h.trigger || "")}</title></circle>`).join("");
    return `<svg viewBox="0 0 ${W} ${H}" class="spark" role="img" aria-label="Posture score over the last ${hist.length} scans">
      <line x1="${P}" x2="${W - P}" y1="${ys(50)}" y2="${ys(50)}" class="grid"/>
      <polyline points="${pts}"/>${dots}</svg>
      <div class="spark-axis"><span>${esc(fmtDate(hist[0].startedAt))}</span><span>now · ${hist[hist.length - 1].score}/100</span></div>`;
  }

  function renderOverview() {
    const r = S.result, paths = r.attackPaths, s = r.scan, post = r.posture;
    const crit = paths.filter(p => p.severity === "critical").length;
    $("#overview-title").textContent = paths.length
      ? `${plural(paths.length, "attack path")} lead from an entry point to confidential data. ${crit ? `${crit === paths.length ? "All" : crit} ${crit === 1 ? "is" : "are"} critical.` : ""}`
      : "No attack path reaches confidential data.";
    $("#scan-meta").textContent =
      `Last scan ${fmtTime(s.finishedAt)}${s.trigger ? ` (${s.trigger})` : ""}. ${s.identitiesScanned} identities and ` +
      `${s.policiesEvaluated} policies checked across ${plural(s.accounts.length, "account")} in ${Math.round(s.durationMs)} ms.`;

    const prev = S.history.length > 1 ? S.history[S.history.length - 2] : null;
    const dScore = prev ? post.score - prev.score : 0, dPaths = prev ? paths.length - prev.paths : 0;
    const chip = (d, goodUp) => !prev || !d ? "" : `<span class="kpi-delta ${(d > 0) === goodUp ? "good" : "bad"}">${d > 0 ? "▲" : "▼"} ${Math.abs(d)}</span>`;
    $("#kpis").innerHTML = `
      <div class="kpi kpi-score"><span class="kpi-label">Posture score</span>
        <span class="kpi-value">${post.score}<small>/100</small></span>${chip(dScore, true)}
        <div class="meter"><span style="width:${post.score}%"></span></div></div>
      <div class="kpi"><span class="kpi-label">Attack paths</span><span class="kpi-value">${paths.length}</span>${chip(dPaths, false)}
        <span class="kpi-note">to confidential data</span></div>
      <div class="kpi"><span class="kpi-label">Open findings</span><span class="kpi-value">${r.findings.length}</span>
        <span class="kpi-note">${post.bySeverity.critical} critical · ${post.bySeverity.high} high</span></div>
      <div class="kpi"><span class="kpi-label">Auto-fixable</span><span class="kpi-value">${post.fixable}</span>
        <span class="kpi-note">with approval</span></div>`;

    const lead = [...paths].sort((a, b) => bySeverity(a, b) || b.length - a.length)[0];
    $("#lead-path").innerHTML = lead ? `
      <div class="path-card">
        <h2><span class="sev-tag sev-${lead.severity}">${SEV_LABEL[lead.severity]}</span>${esc(lead.summary)}</h2>
        ${renderChain(lead, true)}
        <div class="path-foot">
          <span>Select a rule chip to see the misconfiguration behind that link.</span>
          <a href="#paths">See all ${plural(paths.length, "attack path")}</a>
        </div>
      </div>` : `<div class="all-clear">All attack paths to confidential data are closed.</div>`;

    const counts = post.bySeverity;
    $("#sev-bar").innerHTML = SEVERITIES.filter(sv => counts[sv]).map(sv => `<span class="sev-${sv}" style="flex:${counts[sv]}"></span>`).join("");
    $("#sev-bar").setAttribute("aria-label", SEVERITIES.map(sv => `${counts[sv]} ${sv}`).join(", "));
    $("#sev-legend").innerHTML = SEVERITIES.map(sv => `
      <li class="sev-${sv}"><span class="sw"></span><a href="#findings" data-sev-filter="${sv}">${SEV_LABEL[sv]}</a><b>${counts[sv]}</b></li>`).join("");
    $("#trend").innerHTML = sparkline(S.history);
    $("#accounts").innerHTML = s.accounts.map(a => `<li><span>${esc(a.name)}</span><span>${CLOUD_LABEL[a.provider]}</span></li>`).join("");

    const top = [...r.findings].sort((a, b) => b.risk - a.risk || bySeverity(a, b)).slice(0, 6);
    $("#fix-list").innerHTML = top.map(f => `<li><button type="button" data-finding="${f.id}">
        <span class="sev-tag sev-${f.severity}"><span class="sr-only">${SEV_LABEL[f.severity]}</span></span>
        <span class="t">${esc(f.title)}</span>
        <span class="n">${f.pathsClosed ? `Closes ${plural(f.pathsClosed, "path")}` : `Risk ${f.risk}`}</span>
        <span class="r">${esc(f.resource)}${f.fixable ? ' <em class="autofix">auto-fix</em>' : ""}</span>
      </button></li>`).join("") || `<li class="panel-note">Nothing left to fix.</li>`;

    $("#nav-findings-count").textContent = r.findings.length;
    $("#nav-paths-count").textContent = paths.length;
    $("#last-scan").textContent = `Last scan ${ago(s.finishedAt)} · ${s.mode} mode`;
    renderCloudLine(s);
  }

  /* live mode: which clouds answered, and anything that could not be read */
  function renderCloudLine(s) {
    const el = $("#cloudline");
    if (s.mode !== "live") { el.hidden = true; return; }
    const st = s.clouds || {}, names = { aws: "AWS", azure: "Azure" };
    const chips = Object.keys(names).map(k => {
      const v = st[k] || "not configured";
      const cls = v.startsWith("connected") ? "ok" : v === "error" ? "bad" : v === "demo data" ? "demo" : "off";
      return `<span class="cl-chip cl-${cls}">${names[k]}: ${esc(v)}</span>`;
    }).join("");
    const errs = (s.errors || []).map(e => `<li class="cl-err">${esc(e)}</li>`).join("");
    const warns = (s.warnings || []).map(w => `<li>${esc(w)}</li>`).join("");
    const n = (s.errors || []).length + (s.warnings || []).length;
    el.innerHTML = `<div class="cl-row"><strong>Live scan</strong>${chips}</div>` +
      (n ? `<details${(s.errors || []).length ? " open" : ""}><summary>${n} collection note${n > 1 ? "s" : ""}</summary><ul>${errs}${warns}</ul></details>` : "");
    el.hidden = false;
  }

  /* ================= findings ================= */
  const filters = { q: "", provider: "all", sev: new Set(SEVERITIES), status: "open" };

  function renderSeverityToggles() {
    $("#f-severity").insertAdjacentHTML("beforeend", SEVERITIES.map(sv => `
      <label class="sev-${sv}"><input type="checkbox" value="${sv}" checked><span>${SEV_LABEL[sv]}</span></label>`).join(""));
  }

  function syncFilterControls() {
    $("#q").value = filters.q;
    $$('#f-provider input').forEach(i => { i.checked = i.value === filters.provider; });
    $$('#f-severity input').forEach(i => { i.checked = filters.sev.has(i.value); });
    $$('#f-status input').forEach(i => { i.checked = i.value === filters.status; });
  }

  function renderFindings() {
    const q = filters.q.trim().toLowerCase();
    const resolved = S.result.resolved || [];
    $("#resolved-count").textContent = resolved.length ? `(${resolved.length})` : "";
    const match = f => (filters.provider === "all" || f.provider === filters.provider) && filters.sev.has(f.severity)
      && (!q || [f.title, f.resource, f.rule, f.id, f.account].some(v => String(v || "").toLowerCase().includes(q)));

    if (filters.status === "resolved") {
      $("#findings-head").innerHTML = `<tr><th scope="col">Severity</th><th scope="col">Finding</th><th scope="col">Resolved</th><th scope="col" class="col-seen">How</th></tr>`;
      const rows = resolved.filter(match);
      $("#findings-body").innerHTML = rows.map(f => `<tr class="is-resolved">
        <td><span class="sev-tag sev-${f.severity}">${SEV_LABEL[f.severity]}</span></td>
        <td><span class="ft-static">${esc(f.title)}</span><span class="fr">${esc(f.rule)} · ${esc(f.id)}</span></td>
        <td class="seen">${esc(fmtTime(f.resolvedAt))}</td><td class="seen">${esc(f.resolvedBy || "")}</td></tr>`).join("");
      $("#findings-empty-text").textContent = "No resolved findings yet. Fix something and it will show up here.";
      $("#findings-empty").hidden = rows.length > 0;
      $("#findings-table").hidden = rows.length === 0;
      return;
    }
    $("#findings-head").innerHTML = `<tr><th scope="col">Severity</th><th scope="col">Finding</th><th scope="col" class="num">Risk</th>
      <th scope="col">Fix</th><th scope="col" class="col-cloud">Cloud</th><th scope="col" class="col-seen">First seen</th></tr>`;
    const rows = S.result.findings.filter(match).sort((a, b) => bySeverity(a, b) || b.risk - a.risk);
    $("#findings-body").innerHTML = rows.map(f => `
      <tr data-finding="${f.id}">
        <td><span class="sev-tag sev-${f.severity}">${SEV_LABEL[f.severity]}</span></td>
        <td><button type="button" class="ft" data-finding="${f.id}">${esc(f.title)}</button>${f.isNew ? ' <span class="badge-new">NEW</span>' : ""}
            <span class="fr">${esc(f.resource)} · ${esc(f.account)}</span></td>
        <td class="num"><b>${f.risk}</b>${f.pathsClosed ? `<span class="fr">${plural(f.pathsClosed, "path")}</span>` : ""}</td>
        <td>${f.fixable ? '<span class="pill pill-auto">Auto</span>' : '<span class="pill">Manual</span>'}</td>
        <td class="cloud-cell"><span class="cloud">${CLOUD_LABEL[f.provider]}</span></td>
        <td class="seen">${esc(fmtDate(f.firstSeen))}</td>
      </tr>`).join("");
    $("#findings-empty-text").textContent = "No findings match these filters.";
    $("#findings-empty").hidden = rows.length > 0;
    $("#findings-table").hidden = rows.length === 0;
  }

  function bindFilters() {
    $("#q").addEventListener("input", e => { filters.q = e.target.value; renderFindings(); });
    $("#f-provider").addEventListener("change", e => { filters.provider = e.target.value; renderFindings(); });
    $("#f-status").addEventListener("change", e => { filters.status = e.target.value; renderFindings(); });
    $("#f-severity").addEventListener("change", e => {
      e.target.checked ? filters.sev.add(e.target.value) : filters.sev.delete(e.target.value);
      renderFindings();
    });
    $("#clear-filters").addEventListener("click", () => {
      Object.assign(filters, { q: "", provider: "all", sev: new Set(SEVERITIES), status: "open" });
      syncFilterControls(); renderFindings();
    });
  }

  /* ================= attack paths view ================= */
  function renderPaths() {
    const paths = [...S.result.attackPaths].sort(bySeverity);
    $("#path-list").innerHTML = paths.length ? paths.map(p => {
      const fixes = p.findings.map(fid => S.findingsById[fid]).filter(Boolean)
        .map(f => `<button type="button" class="fix-chip sev-${f.severity}" data-finding="${f.id}">${esc(f.rule)} · ${esc(f.title)}${f.fixable ? " · auto-fix" : ""}</button>`).join("");
      return `<article class="path-card" id="path-${p.id}">
        <h2><span class="path-id">${p.id}</span><span class="sev-tag sev-${p.severity}">${SEV_LABEL[p.severity]}</span>${esc(p.summary)}
          <span class="path-len">${plural(p.length, "hop")}</span></h2>
        ${renderChain(p)}
        <div class="path-fixes"><span>Close it by fixing:</span>${fixes}</div>
      </article>`;
    }).join("") : `<div class="all-clear">No attack paths. Every route from an entry point to confidential data is closed.</div>`;
  }

  /* ================= graph ================= */
  const COLS = { external: 0, user: 1, compute: 2, role: 3, data: 4 };
  const COL_TITLES = ["Entry points", "Identities", "Attacker compute", "Roles & assignments", "Data"];
  let G = null;

  function layoutGraph() {
    const g = S.result.graph;
    const deg = {};
    g.edges.forEach(e => { deg[e.from] = (deg[e.from] || 0) + 1; deg[e.to] = (deg[e.to] || 0) + 1; });
    const nodes = g.nodes.filter(n => deg[n.id]);
    const cols = [[], [], [], [], []];
    nodes.forEach(n => {
      let c = COLS[n.kind] ?? 1;
      if (n.kind === "role" && n.id.startsWith("arn:")) c = 3;
      cols[c].push(n);
    });
    cols.forEach(c => c.sort((a, b) => (a.provider || "").localeCompare(b.provider || "") || a.label.localeCompare(b.label)));
    const NW = 168, NH = 34, GAPY = 14, COLW = 220, TOP = 40;
    const pos = {};
    const maxRows = Math.max(...cols.map(c => c.length));
    const H = TOP + maxRows * (NH + GAPY) + 10;
    cols.forEach((c, ci) => {
      const offset = (maxRows - c.length) * (NH + GAPY) / 2;
      c.forEach((n, ri) => { pos[n.id] = { x: 10 + ci * COLW, y: TOP + offset + ri * (NH + GAPY), w: NW, h: NH, n }; });
    });
    return { nodes, pos, W: 10 + 4 * COLW + NW + 10, H, NW, NH, COLW, edges: g.edges.filter(e => pos[e.from] && pos[e.to]) };
  }

  function renderGraph() {
    G = layoutGraph();
    const svg = $("#graph");
    svg.setAttribute("viewBox", `0 0 ${G.W} ${G.H}`);
    svg.style.minWidth = `${Math.round(G.W * 0.8)}px`;
    const ref2sev = {};
    S.result.findings.forEach(f => f.refs.forEach(r => { if (!ref2sev[r] || bySeverity(f, { severity: ref2sev[r] }) < 0) ref2sev[r] = f.severity; }));
    const head = COL_TITLES.map((t, i) => `<text class="g-col" x="${10 + i * G.COLW}" y="18">${t}</text>`).join("");
    const edges = G.edges.map((e, i) => {
      const a = G.pos[e.from], b = G.pos[e.to];
      const x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
      const dx = Math.max(40, (x2 - x1) / 2);
      const d = x2 > x1 ? `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`
        : `M${a.x + a.w / 2},${a.y + a.h} C${a.x + a.w / 2},${a.y + a.h + 30} ${b.x + b.w / 2},${b.y - 30} ${b.x + b.w / 2},${b.y}`;
      const sev = e.refs.map(r => ref2sev[r]).filter(Boolean).sort((x, y) => SEVERITIES.indexOf(x) - SEVERITIES.indexOf(y))[0];
      return `<path class="g-edge ${sev ? "sev-" + sev + " risky" : ""}" data-i="${i}" data-from="${esc(e.from)}" data-to="${esc(e.to)}" d="${d}" marker-end="url(#arrow)"><title>${esc(e.label)}</title></path>`;
    }).join("");
    const nodes = G.nodes.map(n => {
      const p = G.pos[n.id];
      const conf = n.kind === "data" && /confidential/.test(n.detail);
      const lab = n.label.length > 19 ? n.label.slice(0, 18) + "…" : n.label;
      return `<g class="g-node k-${n.kind}${conf ? " conf" : ""}" data-id="${esc(n.id)}" transform="translate(${p.x},${p.y})">
        <rect width="${p.w}" height="${p.h}" rx="6"/>
        <text x="10" y="${p.h / 2 + 4}">${esc(lab)}</text>
        ${n.provider ? `<text class="g-prov" x="${p.w - 8}" y="${p.h / 2 + 4}" text-anchor="end">${n.provider === "aws" ? "AWS" : "AZ"}</text>` : ""}
        <title>${esc(n.label)} — ${esc(n.detail)}</title></g>`;
    }).join("");
    svg.innerHTML = `<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z"/></marker></defs>${head}<g>${edges}</g><g>${nodes}</g>`;

    const entries = G.nodes.filter(n => n.kind === "external");
    const sel = $("#g-entry"), keep = sel.value;
    sel.innerHTML = entries.map(n => `<option value="${esc(n.id)}">${esc(n.label)}</option>`).join("");
    if (entries.some(n => n.id === keep)) sel.value = keep;
    $("#g-run").disabled = !entries.length;
    const ps = $("#g-path"), keepP = ps.value;
    ps.innerHTML = `<option value="">None</option>` + S.result.attackPaths.map(p => `<option value="${p.id}">${p.id}: ${esc(p.summary)}</option>`).join("");
    if (S.pathsById[keepP]) ps.value = keepP;
    $("#g-legend").innerHTML = `<span class="lg risky">edge enabled by a finding</span><span class="lg conf">confidential data</span>`;
    $("#bfs-log").innerHTML = "";
    highlightPath(ps.value);
  }

  function clearGraphMarks() {
    $$("#graph .g-node").forEach(n => n.classList.remove("visiting", "visited", "reached", "on", "dim"));
    $$("#graph .g-edge").forEach(e => e.classList.remove("on", "dim", "tree"));
  }

  function highlightPath(pid) {
    clearGraphMarks();
    const p = S.pathsById[pid];
    if (!p) return;
    const ids = new Set(p.nodes.map(n => n.id));
    const pairs = new Set(p.edges.map(e => e.from + "→" + e.to));
    $$("#graph .g-node").forEach(n => n.classList.add(ids.has(n.dataset.id) ? "on" : "dim"));
    $$("#graph .g-edge").forEach(e => e.classList.add(pairs.has(e.dataset.from + "→" + e.dataset.to) ? "on" : "dim"));
  }

  let bfsRun = 0;
  async function animateBFS() {
    const run = ++bfsRun;
    $("#g-path").value = "";
    clearGraphMarks();
    const start = $("#g-entry").value;
    const adj = {};
    G.edges.forEach(e => (adj[e.from] ||= []).push(e.to));
    const nodeEl = id => $(`#graph .g-node[data-id="${CSS.escape(id)}"]`);
    const label = id => (G.pos[id] ? G.pos[id].n.label : id);
    const isTarget = id => G.pos[id] && G.pos[id].n.kind === "data" && /confidential/.test(G.pos[id].n.detail);
    const log = $("#bfs-log");
    log.innerHTML = `<li><b>Start</b> queue = [${esc(label(start))}]</li>`;
    $$("#graph .g-node").forEach(n => n.classList.add("dim"));
    $$("#graph .g-edge").forEach(e => e.classList.add("dim"));
    const parent = { [start]: null };
    let frontier = [start], level = 0;
    nodeEl(start)?.classList.replace("dim", "visiting");
    while (frontier.length) {
      await sleep(900);
      if (run !== bfsRun) return;
      frontier.forEach(id => nodeEl(id)?.classList.replace("visiting", "visited"));
      const next = [];
      for (const u of frontier) for (const v of adj[u] || []) {
        if (v in parent) continue;
        parent[v] = u; next.push(v);
        const el = nodeEl(v);
        el?.classList.remove("dim"); el?.classList.add(isTarget(v) ? "reached" : "visiting");
        const edge = $(`#graph .g-edge[data-from="${CSS.escape(u)}"][data-to="${CSS.escape(v)}"]`);
        edge?.classList.remove("dim"); edge?.classList.add("tree");
      }
      if (!next.length) break;
      level++;
      const hits = next.filter(isTarget);
      log.insertAdjacentHTML("beforeend", `<li><b>Level ${level}</b> visit ${next.map(v => esc(label(v))).join(", ")}${hits.length ? ` — <span class="hit">reached confidential data: ${hits.map(h => esc(label(h))).join(", ")}</span>` : ""}</li>`);
      frontier = next;
    }
    const reached = Object.keys(parent).filter(isTarget);
    log.insertAdjacentHTML("beforeend", `<li><b>Done</b> ${reached.length ? `${plural(reached.length, "confidential resource")} reachable. Shortest path = follow parent pointers back to the start.` : "No confidential data reachable from here."}</li>`);
  }

  /* ================= audit ================= */
  function renderAudit() {
    const rows = S.audit;
    $("#nav-audit-count").textContent = rows.filter(a => a.action === "fix").length || "";
    $("#audit-body").innerHTML = rows.map(a => {
      const d = a.details || {};
      let more = "";
      if (d.before !== undefined || d.apiCalls) {
        more = `<details><summary>Show change</summary>
          ${d.apiCalls ? `<p class="mini">API calls: <code>${d.apiCalls.map(esc).join("</code>, <code>")}</code></p>` : ""}
          <div class="diff-grid"><div><span class="mini">Before</span><pre class="code">${esc(JSON.stringify(d.before, null, 2))}</pre></div>
          <div><span class="mini">After</span><pre class="code">${esc(JSON.stringify(d.after, null, 2))}</pre></div></div></details>`;
      } else if (d.stages) {
        more = `<details><summary>Stages</summary><ul class="mini">${d.stages.map(s => `<li>${esc(s.name)}: ${esc(s.detail)} (${s.ms} ms)</li>`).join("")}</ul></details>`;
      } else if (d.detail) {
        more = `<p class="mini">${esc(d.detail)}</p>`;
      }
      return `<tr class="audit-${a.action}${a.undone ? " undone" : ""}">
        <td class="seen">${esc(fmtTime(a.ts))}</td>
        <td><span class="pill pill-${a.action}">${esc(a.action)}</span>${a.result !== "success" ? ' <span class="pill pill-fail">failed</span>' : ""}</td>
        <td>${esc(a.summary)}${a.target ? `<span class="fr">${esc(a.target)}${a.findingId ? " · " + esc(a.findingId) : ""} · by ${esc(a.actor)} · ${esc(a.mode)}</span>` : ""}${a.undone ? '<span class="fr">rolled back</span>' : ""}${more}</td>
        <td>${a.canUndo && can("admin") ? `<button type="button" class="btn btn-ghost btn-sm" data-undo="${a.id}">Undo</button>` : ""}</td>
      </tr>`;
    }).join("");
  }

  function renderRules() {
    $("#nav-rules-count").textContent = S.rules.length;
    $("#rules-body").innerHTML = S.rules.map(r => `<tr>
      <td><span class="mono">${esc(r.id)}</span><span class="fr">${CLOUD_LABEL[r.provider]}</span></td>
      <td><b>${esc(r.title)}</b><span class="fr wrap">${esc(r.doc)}</span></td>
      <td><span class="sev-tag sev-${r.default_severity}">${SEV_LABEL[r.default_severity]}</span></td>
      <td class="seen">${esc(r.reference)}</td></tr>`).join("");
  }

  /* ================= drawer + fix flow ================= */
  let lastFocus = null;

  function openFinding(id) {
    const f = S.findingsById[id];
    if (!f) return;
    lastFocus = document.activeElement;
    const tag = $("#d-sev");
    tag.className = `sev-tag sev-${f.severity}`;
    tag.textContent = SEV_LABEL[f.severity];
    $("#d-title").textContent = f.title;
    $("#d-facts").innerHTML = `
      <dt>Resource</dt><dd class="mono">${esc(f.resource)}</dd>
      <dt>Account</dt><dd>${esc(f.account)} (${CLOUD_LABEL[f.provider]})</dd>
      <dt>Rule</dt><dd class="mono">${esc(f.rule)} · ${esc(f.id)}</dd>
      <dt>Risk score</dt><dd><b>${f.risk}</b> (${SEV_LABEL[f.severity]}${f.pathsClosed ? `, closes ${plural(f.pathsClosed, "attack path")}` : ""})</dd>
      <dt>First seen</dt><dd>${esc(fmtTime(f.firstSeen))}</dd>`;
    $("#d-desc").textContent = f.description;
    const ps = (f.pathIds || []).map(pid => S.pathsById[pid]).filter(Boolean);
    $("#d-paths").innerHTML = ps.length
      ? `<p class="in-paths">Fixing this closes ${ps.map(p => `<a href="#paths" data-goto-path="${p.id}">${p.id}: ${esc(p.summary.charAt(0).toLowerCase() + p.summary.slice(1))}</a>`).join(" and ")}.</p>` : "";
    $("#d-steps").innerHTML = f.remediation.map(s => `<li>${esc(s)}</li>`).join("");
    $("#d-evidence").textContent = JSON.stringify(f.evidence, null, 2);
    renderFixBox(f);
    $("#scrim").hidden = false;
    $("#drawer").hidden = false;
    $("#drawer").scrollTop = 0;
    $("#d-close").focus();
  }

  function renderFixBox(f) {
    const box = $("#d-fix");
    if (!f.fixable) {
      box.innerHTML = `<div class="fix-head manual"><b>Manual fix</b><span>This needs a person (for example registering an MFA device or rotating a secret in the app that uses it).</span></div>`;
      return;
    }
    if (!can("analyst")) {
      box.innerHTML = `<div class="fix-head manual"><b>Automatic fix available</b><span>${esc(f.fix.label)}. Viewers can't preview or apply fixes.</span></div>`;
      return;
    }
    box.innerHTML = `<div class="fix-head"><b>Automatic fix available</b><span>${esc(f.fix.label)}</span>
      <button type="button" class="btn" id="fix-preview">Preview fix</button></div><div id="fix-plan"></div>`;
    $("#fix-preview").onclick = () => previewFix(f);
  }

  function lineDiff(a, b) {
    const A = a.split("\n"), B = b.split("\n"), n = A.length, m = B.length;
    const L = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--)
      L[i][j] = A[i] === B[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    const out = [];
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (A[i] === B[j]) { out.push([" ", A[i]]); i++; j++; }
      else if (L[i + 1][j] >= L[i][j + 1]) out.push(["-", A[i++]]);
      else out.push(["+", B[j++]]);
    }
    while (i < n) out.push(["-", A[i++]]);
    while (j < m) out.push(["+", B[j++]]);
    return out.map(([t, l]) => `<span class="dl d${t === "+" ? "add" : t === "-" ? "del" : "eq"}">${t} ${esc(l)}</span>`).join("");
  }

  function fmtCall(c) {
    const args = Object.entries(c.args).map(([k, v]) => {
      let s = typeof v === "string" ? v : JSON.stringify(v);
      if (s.length > 140) s = s.slice(0, 137) + "…";
      return `${k}=${typeof v === "string" ? JSON.stringify(s) : s}`;
    });
    return `${c.call}(\n    ${args.join(",\n    ")}\n)`;
  }

  async function previewFix(f) {
    const holder = $("#fix-plan");
    holder.innerHTML = `<p class="mini">Building the remediation plan and running a what-if scan…</p>`;
    let plan;
    try { plan = await api(`/api/findings/${f.id}/fix`); }
    catch (err) { holder.innerHTML = `<p class="err">${esc(err.message)}</p>`; return; }
    const pred = plan.predicted;
    const before = JSON.stringify(plan.before, null, 2) || "null", after = JSON.stringify(plan.after, null, 2) || "null (deleted)";
    const blocked = plan.mode === "live" && !plan.liveEnabled;
    const direct = can("admin") && !plan.twoPersonRule;
    const pending = plan.pending && plan.pending.length;
    holder.innerHTML = `
      ${pred ? `<div class="impact"><div><span class="mini">Posture</span><b>${pred.scoreBefore} → ${pred.scoreAfter}</b></div>
        <div><span class="mini">Attack paths</span><b>${pred.pathsBefore} → ${pred.pathsAfter}</b></div>
        <div><span class="mini">Target</span><b class="small">${esc(plan.target)}</b></div></div>` : `<p class="mini">Target: ${esc(plan.target)}</p>`}
      ${plan.pathsClosed.length ? `<p class="mini">Closes: ${plan.pathsClosed.map(esc).join("; ")}</p>` : ""}
      <span class="mini">Change (− removed, + added)</span>
      <pre class="code diff">${lineDiff(before, after)}</pre>
      <span class="mini">${plan.mode === "live" ? "SDK calls that will run" : "SDK calls this maps to in a real account"}</span>
      <pre class="code">${plan.apiCalls.map(c => esc(fmtCall(c))).join("\n\n")}</pre>
      ${blocked ? `<p class="err">Live remediation is switched off. Start the server with CLOUDSENTRY_ALLOW_LIVE_FIX=true to allow changes.</p>` : ""}
      ${plan.twoPersonRule ? `<p class="mini">Two-person rule is on: an analyst requests the fix, a different admin approves it.</p>` : ""}
      <div class="fix-actions">
        ${direct ? `<button type="button" class="btn" id="fix-apply" ${blocked ? "disabled" : ""}>Approve &amp; apply fix</button>` : ""}
        ${!direct ? (pending ? `<span class="pill pill-inject">Approval pending (request #${plan.pending[0].id} by ${esc(plan.pending[0].requestedBy)})</span>`
          : `<button type="button" class="btn" id="fix-request">Request approval</button>`) : ""}
        <button type="button" class="btn btn-ghost" id="fix-cancel">Cancel</button>
      </div>`;
    const rq = $("#fix-request");
    if (rq) rq.onclick = async () => {
      rq.disabled = true; rq.textContent = "Sending…";
      try {
        const r = await api(`/api/findings/${f.id}/request`, { method: "POST", body: JSON.stringify({ note: "Requested from the dashboard" }) });
        rq.outerHTML = `<span class="pill pill-inject">Approval pending (request #${r.id})</span>`;
        window.CSX && window.CSX.refreshBadges();
      } catch (err) { rq.disabled = false; rq.textContent = "Request approval"; holder.insertAdjacentHTML("beforeend", `<p class="err">${esc(err.message)}</p>`); }
    };
    $("#fix-cancel").onclick = () => { holder.innerHTML = ""; };
    if ($("#fix-apply")) $("#fix-apply").onclick = async () => {
      const btn = $("#fix-apply");
      btn.disabled = true; btn.textContent = "Applying and re-scanning…";
      try {
        const out = await api(`/api/findings/${f.id}/fix`, { method: "POST", body: JSON.stringify({ approve: true, actor: "analyst" }) });
        closeFinding();
        await refreshAfter(out.result);
        banner("good", deltaHtml(out.result.delta, `Fixed: ${plan.label}.`));
      } catch (err) {
        btn.disabled = false; btn.textContent = "Approve & apply fix";
        holder.insertAdjacentHTML("beforeend", `<p class="err">${esc(err.message)}</p>`);
      }
    };
  }

  function closeFinding() {
    if ($("#drawer").hidden) return;
    $("#drawer").hidden = true;
    $("#scrim").hidden = true;
    if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
  }

  function bindGlobalClicks() {
    document.addEventListener("click", e => {
      const goto = e.target.closest("[data-goto-path]");
      if (goto) {
        closeFinding();
        requestAnimationFrame(() => document.getElementById(`path-${goto.dataset.gotoPath}`)?.scrollIntoView({ block: "start" }));
        return;
      }
      const sevLink = e.target.closest("[data-sev-filter]");
      if (sevLink) {
        Object.assign(filters, { q: "", provider: "all", sev: new Set([sevLink.dataset.sevFilter]), status: "open" });
        syncFilterControls(); renderFindings();
        return;
      }
      const und = e.target.closest("[data-undo]");
      if (und) { undoEvent(+und.dataset.undo, und); return; }
      const trigger = e.target.closest("[data-finding]");
      if (trigger && !trigger.closest("#drawer")) openFinding(trigger.dataset.finding);
      if (!e.target.closest("#drift-menu")) closeDriftMenu();
    });
    $("#d-close").addEventListener("click", closeFinding);
    $("#scrim").addEventListener("click", closeFinding);
    document.addEventListener("keydown", e => {
      if (e.key === "Escape") { closeFinding(); closeDriftMenu(); }
      if (e.key === "Tab" && !$("#drawer").hidden) trapFocus(e);
    });
  }

  function trapFocus(e) {
    const focusable = $$("#drawer button:not([disabled]), #drawer a[href], #drawer summary");
    const first = focusable[0], last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }

  /* ================= scan / drift / reset / undo ================= */
  async function refreshAfter(result) {
    setResult(result);
    [S.history, S.audit] = await Promise.all([api("/api/scans"), api("/api/audit")]);
    renderAll();
  }

  async function runScan() {
    const btn = $("#btn-scan");
    btn.disabled = true;
    const names = ["Collect", "Normalise", "Detect", "Map paths", "Score"];
    const blurbs = ["Reading IAM, RBAC, storage and key settings from each cloud",
      "Converting AWS and Azure permissions into one model",
      "Running every detection rule against the model",
      "Breadth-first search from entry points to confidential data",
      "Weighting findings by severity, paths closed and data sensitivity"];
    $("#stages").innerHTML = names.map((n, i) => `<li class="stage" data-i="${i}"><span class="st-dot"></span><div><b>${n}</b><span class="st-detail">${blurbs[i]}</span></div><span class="st-ms"></span></li>`).join("");
    $("#scan-modal-foot").textContent = "";
    $("#scan-modal-close").hidden = true;
    $("#scan-scrim").hidden = false;
    $("#scan-modal").hidden = false;
    const req = api("/api/scans", { method: "POST" });
    const items = $$("#stages .stage");
    let result, error;
    req.then(r => { result = r; }, e => { error = e; });
    for (let i = 0; i < items.length; i++) {
      items[i].classList.add("running");
      await sleep(520);
      while (i === items.length - 1 && !result && !error) await sleep(80);
      if (error) break;
      items[i].classList.replace("running", "done");
      if (result) {
        const st = result.scan.stages[i];
        if (st) { $(".st-detail", items[i]).textContent = st.detail; $(".st-ms", items[i]).textContent = `${st.ms} ms`; }
      }
    }
    if (result) {
      result.scan.stages.forEach((st, i) => { $(".st-detail", items[i]).textContent = st.detail; $(".st-ms", items[i]).textContent = `${st.ms} ms`; });
      $("#scan-modal-foot").innerHTML = `<b>${plural(result.findings.length, "finding")}</b> · <b>${plural(result.attackPaths.length, "attack path")}</b> · posture <b>${result.posture.score}/100</b> · ${Math.round(result.scan.durationMs)} ms total`;
      await refreshAfter(result);
    } else {
      $("#scan-modal-foot").innerHTML = `<span class="err">${esc(error.message)}</span>`;
    }
    $("#scan-modal-close").hidden = false;
    $("#scan-modal-close").focus();
    btn.disabled = false;
  }

  function closeScanModal() { $("#scan-modal").hidden = true; $("#scan-scrim").hidden = true; }

  function closeDriftMenu() { $("#drift-pop").hidden = true; $("#btn-drift").setAttribute("aria-expanded", "false"); }

  async function inject(id) {
    closeDriftMenu();
    try {
      const r = await api(`/api/demo/inject/${id}`, { method: "POST" });
      await refreshAfter(r);
      const sc = S.status.scenarios.find(s => s.id === id);
      if (r.guardrailApplied) banner("good", deltaHtml(r.delta, `Drift detected (${sc ? sc.label : id}) and auto-fixed by a guardrail: ${r.guardrailApplied.join("; ")}.`));
      else banner("warn", deltaHtml(r.delta, `Drift detected after: ${sc ? sc.label : id}.`));
    } catch (err) { banner("warn", esc(err.message)); }
  }

  let resetArmed = null;
  async function resetDemo() {
    const b = $("#btn-reset");
    if (!resetArmed) {
      b.textContent = "Click again to reset";
      resetArmed = setTimeout(() => { resetArmed = null; b.textContent = "Reset demo"; }, 3500);
      return;
    }
    clearTimeout(resetArmed); resetArmed = null;
    b.textContent = "Resetting…"; b.disabled = true;
    try {
      const r = await api("/api/demo/reset", { method: "POST" });
      await refreshAfter(r);
      banner("good", "Demo cloud restored to the original snapshot and re-scanned.");
    } catch (err) { banner("warn", esc(err.message)); }
    b.textContent = "Reset demo"; b.disabled = false;
  }

  async function undoEvent(id, btn) {
    btn.disabled = true; btn.textContent = "Rolling back…";
    try {
      const r = await api(`/api/audit/${id}/undo`, { method: "POST" });
      await refreshAfter(r);
      banner("warn", deltaHtml(r.delta, "Rolled back."));
    } catch (err) { btn.disabled = false; btn.textContent = "Undo"; banner("warn", esc(err.message)); }
  }

  /* ================= routing ================= */
  const VIEWS = [...document.querySelectorAll("section.view")].map(s => s.id.replace("view-", ""));

  function route() {
    const view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "overview";
    VIEWS.forEach(v => { $(`#view-${v}`).hidden = v !== view; });
    $$(".nav a").forEach(a => a.dataset.view === view ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
    document.title = view === "overview" ? "CloudSentry" : `${$(`#view-${view} h1`).textContent} | CloudSentry`;
    window.scrollTo(0, 0);
    window.CSX && window.CSX.onRoute(view);
  }

  function renderAll() {
    if (!S.result) return;
    renderOverview(); renderFindings(); renderPaths(); renderGraph(); renderAudit();
    window.CSX && window.CSX.renderAll();
  }

  async function checkHealth() {
    const el = $("#health"), text = $("#health-text");
    try {
      const body = await api("/health");
      if (body.status !== "ok") throw new Error();
      el.className = "health ok"; text.textContent = `API connected · ${body.mode} mode`;
      if (body.mode === "demo") $("#mode-badge").hidden = false;
      else {
        $("#live-badge").hidden = false;
        try {
          const st = await api("/api/status");
          const parts = [];
          if (st.awsEmulator) parts.push("AWS: local emulator (real AWS API calls, not a real account).");
          if (st.azureEmulator) parts.push("Azure: local emulator (real Azure SDK calls, not a real subscription).");
          if ((st.demoClouds || []).length) parts.push(`${st.demoClouds.map(c => c === "aws" ? "AWS" : "Azure").join(", ")}: demo data.`);
          parts.push(st.liveFixEnabled
            ? (st.awsEmulator || st.azureEmulator ? "Approved fixes run the real SDK calls against the emulator." : "Approved fixes WILL change real resources.")
            : "Read-only: fixes can be previewed but not applied.");
          $("#live-badge-text").textContent = parts.join(" ");
          if (st.awsEmulator || st.azureEmulator) $("#live-badge strong").textContent =
            "Live mode · " + [st.awsEmulator && "AWS", st.azureEmulator && "Azure"].filter(Boolean).join(" + ") + " emulator";
        } catch { /* status needs sign-in; badge text stays generic */ }
      }
    } catch {
      el.className = "health down"; text.textContent = "API not reachable. Start backend/app.py.";
    }
  }

  async function init() {
    renderSeverityToggles(); bindFilters(); bindGlobalClicks();
    window.addEventListener("hashchange", route);
    route();
    $("#btn-scan").onclick = runScan;
    $("#scan-modal-close").onclick = closeScanModal;
    $("#g-run").onclick = animateBFS;
    $("#g-path").onchange = e => { bfsRun++; $("#bfs-log").innerHTML = ""; highlightPath(e.target.value); };
    $("#btn-reset").onclick = resetDemo;
    $("#btn-drift").onclick = () => {
      const pop = $("#drift-pop"), open = pop.hidden;
      pop.hidden = !open; $("#btn-drift").setAttribute("aria-expanded", String(open));
    };
    await checkHealth();
    try {
      [S.status, S.rules, S.history, S.audit] = await Promise.all([api("/api/status"), api("/api/rules"), api("/api/scans"), api("/api/audit")]);
    } catch { return; }
    S.me = S.status.user;
    document.body.dataset.role = S.me.role;
    $("#user-chip").innerHTML = `<b>${esc(S.me.username)}</b><span>${esc(S.me.role)}</span>`;
    $("#btn-scan").hidden = !can("analyst");
    renderRules();
    if (S.status.mode === "demo") {
      $("#drift-menu").hidden = !can("analyst"); $("#btn-reset").hidden = !can("admin");
      $("#drift-pop").innerHTML = S.status.scenarios.map(s => `<button type="button" role="menuitem" data-scenario="${s.id}">
        <b>${esc(s.label)}</b><span>${CLOUD_LABEL[s.provider]} · ${esc(s.detail)}</span></button>`).join("");
      $$("#drift-pop [data-scenario]").forEach(b => { b.onclick = () => inject(b.dataset.scenario); });
    }
    if (S.status.lastScan) {
      setResult(await api("/api/scans/latest"));
      renderAll();
    } else if (can("analyst")) {
      await runScan();
    }
    window.CSX && window.CSX.init();
    setInterval(poll, 5000);
  }

  // Background changes (scheduled scans, guardrails, other users) show up without a reload.
  async function poll() {
    if (document.hidden) return;
    let st;
    try { st = await api("/api/status"); } catch { return; }
    S.status = st;
    window.CSX && window.CSX.badges(st);
    const id = st.lastScan && st.lastScan.id;
    if (id && S.result && id !== S.result.scan.id && $("#scan-modal").hidden) {
      const r = await api("/api/scans/latest");
      await refreshAfter(r);
      if (!/re-scan after fix|manual scan|after drift|least-privilege|fix plan|after undo/.test(r.scan.trigger || "") || r.guardrailApplied)
        banner(r.guardrailApplied ? "good" : "warn", deltaHtml(r.delta, r.guardrailApplied ? `Guardrail auto-fixed: ${r.guardrailApplied.join("; ")}.` : `Background update (${r.scan.trigger}).`));
    }
  }

  window.CS = { api, S, $, $$, esc, plural, can, renderChain, banner, deltaHtml, openFinding, refreshAfter, setResult,
    fmtTime, fmtDate, ago, SEVERITIES, SEV_LABEL, CLOUD_LABEL, bySeverity, lineDiff, fmtCall, sleep };

  init();
})();
