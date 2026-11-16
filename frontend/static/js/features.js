/* CloudSentry v3 pages: fix plan (optimiser), access explorer, least-privilege generator,
   approvals, compliance, alerts, settings. Uses helpers exported by app.js as window.CS. */
(() => {
  "use strict";
  const C = () => window.CS;
  const cache = { fixplan: null, catalogue: null, lpList: null, settings: null };
  let current = "overview";

  const sevTag = s => `<span class="sev-tag sev-${s}">${C().SEV_LABEL[s] || s}</span>`;
  const pill = (txt, cls = "") => `<span class="pill ${cls}">${C().esc(txt)}</span>`;
  const fchip = f => `<button type="button" class="fix-chip sev-${f.severity}" data-finding="${f.id}">${C().esc(f.rule || f.id)} · ${C().esc(f.title)}</button>`;

  function miniChain(nodes, edges, sev = "low") {
    return C().renderChain({ severity: sev, summary: nodes.map(n => n.label).join(" → "), nodes,
      edges: edges.map(e => ({ ...e, findings: e.findings || [] })) });
  }

  function err(el, e) { el.innerHTML = `<p class="err">${C().esc(e.message || e)}</p>`; }

  /* ---------------- badges ---------------- */
  function badges(st) {
    const n = st.unreadAlerts || 0;
    const b = C().$("#bell-count"), nb = C().$("#nav-alerts-count");
    b.textContent = nb.textContent = n > 99 ? "99+" : n;
    b.hidden = nb.hidden = !n;
    C().$("#nav-approvals-count").textContent = st.pendingRequests || "";
  }
  async function refreshBadges() { try { badges(await C().api("/api/status")); } catch { /* ignore */ } }

  /* ---------------- fix plan ---------------- */
  async function loadFixPlan(force) {
    const el = C().$("#fixplan-body");
    if (!cache.fixplan || force) {
      el.innerHTML = `<p class="panel-note">Searching fix combinations…</p>`;
      try { cache.fixplan = await C().api("/api/fix-plan"); } catch (e) { return err(el, e); }
    }
    const p = cache.fixplan, esc = C().esc;
    if (!p.paths) { el.innerHTML = `<div class="all-clear">No attack paths left, so there is nothing to plan.</div>`; return; }
    const o = p.optimal, g = p.greedy;
    const steps = o.fixes.map((f, i) => `<li class="plan-step">
        <span class="step-n">${i + 1}</span>
        <div><button type="button" class="link-btn" data-finding="${f.id}">${esc(f.title)}</button>
          <span class="fr">${sevTag(f.severity)} · ${esc(f.rule)} · ${f.auto ? "automatic fix (cost 1)" : "manual fix (cost 3)"}</span></div>
        <div class="step-gain"><b>+${f.newlyClosed}</b> path${f.newlyClosed === 1 ? "" : "s"}
          <div class="meter"><span style="width:${Math.round(100 * f.closedSoFar / p.paths)}%"></span></div>
          <span class="fr">${f.closedSoFar}/${p.paths} closed</span></div></li>`).join("");
    const list = arr => arr.map(f => `<li>${esc(f.title)} <span class="fr">${esc(f.rule)}${f.auto ? "" : " · manual"}</span></li>`).join("");
    const autoCount = o.fixes.filter(f => f.auto).length;
    el.innerHTML = `
      <div class="kpis">
        <div class="kpi"><span class="kpi-label">Attack paths to close</span><span class="kpi-value">${p.paths}</span><span class="kpi-note">${p.candidates} findings sit on them</span></div>
        <div class="kpi"><span class="kpi-label">Fix everything on a path</span><span class="kpi-value">${p.naive.count}</span><span class="kpi-note">naive approach</span></div>
        <div class="kpi"><span class="kpi-label">Greedy plan</span><span class="kpi-value">${g.count}</span><span class="kpi-note">cost ${g.cost} · ${g.ms} ms</span></div>
        <div class="kpi kpi-score"><span class="kpi-label">Optimal plan</span><span class="kpi-value">${o.count}</span><span class="kpi-note">cost ${o.cost} · ${o.evaluated.toLocaleString()} combinations in ${o.ms} ms${o.proven ? " · proven optimal" : ""}</span></div>
      </div>
      ${p.uncovered.length ? `<p class="err">These paths can't be closed by the listed findings: ${p.uncovered.map(esc).join("; ")}</p>` : ""}
      <div class="overview-grid">
        <section class="panel">
          <h2>Recommended order</h2>
          <p class="panel-note">Each step closes the most remaining paths. ${o.count} fixes instead of ${p.naive.count} close all ${p.paths} paths.</p>
          <ol class="plan-steps">${steps}</ol>
          ${C().can("admin") ? `<div class="fix-actions"><button type="button" class="btn" id="plan-apply" ${autoCount ? "" : "disabled"}>Apply the ${autoCount} automatic fix${autoCount === 1 ? "" : "es"}</button>
            <button type="button" class="btn btn-ghost" id="plan-refresh">Recalculate</button></div>` : `<p class="mini">Only admins can apply the plan.</p>`}
        </section>
        <section class="panel">
          <h2>Greedy vs optimal</h2>
          <p class="panel-note">Greedy: pick the fix with the best paths-closed ÷ cost, repeat. Exact: try every combination up to the greedy size and keep the cheapest that closes all paths. Every candidate set is checked by removing its settings and re-running BFS.</p>
          <div class="diff-grid"><div><h3 class="subhead">Greedy · ${g.count} fixes · cost ${g.cost}</h3><ol class="plain-list">${list(g.fixes)}</ol></div>
          <div><h3 class="subhead">Optimal · ${o.count} fixes · cost ${o.cost}</h3><ol class="plain-list">${list(o.fixes)}</ol></div></div>
          <p class="mini">${g.cost === o.cost ? "Here greedy already found the optimum." : `Exact search saved ${g.cost - o.cost} cost units over greedy.`}</p>
        </section>
      </div>`;
    const ap = C().$("#plan-apply");
    if (ap) ap.onclick = async () => {
      ap.disabled = true; ap.textContent = "Applying fixes and re-scanning…";
      try {
        const out = await C().api("/api/fix-plan/apply", { method: "POST", body: JSON.stringify({ approve: true }) });
        cache.fixplan = null;
        await C().refreshAfter(out.result);
        C().banner("good", C().deltaHtml(out.result.delta, `Fix plan applied: ${out.applied.length} automatic fixes.`) +
          (out.manual.length ? `<div class="delta-list"><span>Still needs a person</span><ul>${out.manual.map(m => `<li>${esc(m)}</li>`).join("")}</ul></div>` : ""));
        loadFixPlan(true);
      } catch (e) { ap.disabled = false; ap.textContent = "Apply"; C().banner("warn", esc(e.message)); }
    };
    const rf = C().$("#plan-refresh");
    if (rf) rf.onclick = () => loadFixPlan(true);
  }

  /* ---------------- access explorer ---------------- */
  async function loadAccess(force) {
    const sel = C().$("#access-select"), esc = C().esc;
    if (!cache.catalogue || force) {
      try { cache.catalogue = await C().api("/api/access/catalogue"); } catch (e) { return err(C().$("#access-body"), e); }
    }
    const mode = C().$('input[name="access-mode"]:checked').value;
    const keep = sel.dataset[mode] || sel.value;
    C().$("#access-label").firstChild.textContent = mode === "identity" ? "Identity " : "Resource ";
    sel.innerHTML = mode === "identity"
      ? cache.catalogue.identities.map(i => `<option value="${esc(i.id)}">${esc(i.name)} · ${C().CLOUD_LABEL[i.provider]} ${esc(i.kind.replace("_", " "))}</option>`).join("")
      : cache.catalogue.resources.map(r => `<option value="${esc(r.id)}">${esc(r.label)} · ${esc(r.detail)}</option>`).join("");
    if ([...sel.options].some(o => o.value === keep)) sel.value = keep;
    await queryAccess();
  }

  async function queryAccess() {
    const sel = C().$("#access-select"), body = C().$("#access-body"), esc = C().esc;
    const mode = C().$('input[name="access-mode"]:checked').value;
    sel.dataset[mode] = sel.value;
    if (!sel.value) { body.innerHTML = ""; return; }
    body.innerHTML = `<p class="panel-note">Running BFS…</p>`;
    try {
      if (mode === "identity") {
        const r = await C().api(`/api/access/identity?id=${encodeURIComponent(sel.value)}`);
        const conf = r.reachable.filter(x => /confidential/.test(x.resource.detail));
        body.innerHTML = `
          <div class="kpis">
            <div class="kpi"><span class="kpi-label">Data it can reach</span><span class="kpi-value">${r.reachable.length}</span><span class="kpi-note">${conf.length} confidential</span></div>
            <div class="kpi"><span class="kpi-label">Permission statements</span><span class="kpi-value">${r.grants.length}</span><span class="kpi-note">after normalisation</span></div>
            <div class="kpi"><span class="kpi-label">Logged activity</span><span class="kpi-value">${r.activity.events}</span><span class="kpi-note">${r.activity.actionsUsed.length} distinct actions</span></div>
          </div>
          <section class="panel"><h2>Effective permissions</h2>
            <div class="table-wrap flat"><table class="findings"><thead><tr><th>Effect</th><th>Actions</th><th>On</th><th class="col-seen">Comes from</th></tr></thead><tbody>
            ${r.grants.map(g => `<tr><td>${pill(g.effect, g.effect === "Deny" ? "pill-fail" : "")}</td><td class="mono">${g.actions.map(esc).join("<br>")}${g.dataActions && g.dataActions.length ? `<br><span class="fr">data: ${g.dataActions.map(esc).join(", ")}</span>` : ""}</td>
              <td class="mono">${g.resources.map(esc).join("<br>")}</td><td class="seen">${esc(g.source)}${g.via ? `<span class="fr">${esc(g.via)}</span>` : ""}</td></tr>`).join("") || `<tr><td colspan="4">No permissions.</td></tr>`}
            </tbody></table></div></section>
          <h2 class="section-h">What ${esc(r.identity.label)} can reach (BFS)</h2>
          ${r.reachable.map(x => `<article class="path-card"><h2>${esc(x.resource.label)} <span class="path-len">${x.hops} hop${x.hops === 1 ? "" : "s"} · ${esc(x.resource.detail)}</span></h2>${miniChain(x.nodes, x.edges, /confidential/.test(x.resource.detail) ? "high" : "low")}</article>`).join("")
            || `<div class="all-clear">This identity cannot reach any data resource.</div>`}`;
      } else {
        const r = await C().api(`/api/access/resource?id=${encodeURIComponent(sel.value)}`);
        body.innerHTML = `
          <div class="kpis">
            <div class="kpi"><span class="kpi-label">Can reach ${esc(r.resource.label)}</span><span class="kpi-value">${r.count}</span><span class="kpi-note">identities, roles and entry points</span></div>
            <div class="kpi"><span class="kpi-label">From outside</span><span class="kpi-value">${r.entryPoints}</span><span class="kpi-note">attacker entry points</span></div>
          </div>
          ${r.rows.map(x => `<article class="path-card"><h2>${esc(x.who.label)} <span class="path-len">${x.hops} hop${x.hops === 1 ? "" : "s"} · ${esc(x.who.detail)}</span></h2>${miniChain(x.nodes, x.edges, x.who.kind === "external" ? "critical" : "low")}</article>`).join("")
            || `<div class="all-clear">Nothing can reach this resource.</div>`}`;
      }
    } catch (e) { err(body, e); }
  }

  /* ---------------- least privilege ---------------- */
  async function loadLP(force) {
    const sel = C().$("#lp-select"), esc = C().esc;
    if (!cache.lpList || force) {
      try { cache.lpList = await C().api("/api/least-privilege"); } catch (e) { return err(C().$("#lp-body"), e); }
      const keep = sel.value;
      sel.innerHTML = cache.lpList.map(i => `<option value="${esc(i.id)}">${esc(i.name)} · ${C().CLOUD_LABEL[i.provider]} · ${i.events} logged calls</option>`).join("");
      const pref = cache.lpList.find(i => i.name === "ci-deploy");
      sel.value = [...sel.options].some(o => o.value === keep) ? keep : (pref ? pref.id : sel.value);
    }
    await queryLP();
  }

  async function queryLP() {
    const sel = C().$("#lp-select"), body = C().$("#lp-body"), esc = C().esc;
    if (!sel.value) { body.innerHTML = `<p class="panel-note">No activity logs found.</p>`; return; }
    body.innerHTML = `<p class="panel-note">Learning from activity logs…</p>`;
    let r;
    try { r = await C().api(`/api/least-privilege?id=${encodeURIComponent(sel.value)}`); } catch (e) { return err(body, e); }
    if (!r.available) { body.innerHTML = `<p class="panel-note">${esc(r.reason)}</p>`; return; }
    const im = r.impact;
    const json = JSON.stringify(r.proposed, null, 2);
    body.innerHTML = `
      <div class="kpis">
        <div class="kpi"><span class="kpi-label">Calls learned from</span><span class="kpi-value">${r.events}</span><span class="kpi-note">${r.excludedAnomalous ? `${r.excludedAnomalous} suspicious calls ignored` : "no suspicious calls"}</span></div>
        <div class="kpi"><span class="kpi-label">Granted → used</span><span class="kpi-value">${r.current.length} → ${r.usedActions.length}</span><span class="kpi-note">permission patterns → actions</span></div>
        <div class="kpi"><span class="kpi-label">Paths through ${esc(r.principal.name)}</span><span class="kpi-value">${im.pathsViaBefore} → ${im.pathsViaAfter}</span><span class="kpi-note">all paths ${im.pathsBefore} → ${im.pathsAfter}</span></div>
        <div class="kpi"><span class="kpi-label">Verified</span><span class="kpi-value">${r.verified ? "✓" : "✗"}</span><span class="kpi-note">${r.verified ? "every observed call still allowed" : "some calls would be blocked"}</span></div>
      </div>
      <div class="overview-grid">
        <section class="panel"><h2>Current permissions</h2>
          <p class="panel-note">Granted − used = removed. Wildcards that were used get narrowed to the exact actions.</p>
          <div class="table-wrap flat"><table class="findings"><thead><tr><th>Granted</th><th>Used by observed calls</th></tr></thead><tbody>
          ${r.current.map(c => `<tr><td class="mono">${esc(c.pattern)}<span class="fr">${esc(c.resources.join(", "))} · ${esc(c.source)}</span></td>
            <td>${c.unused ? pill("never used → removed", "pill-fail") : c.usedBy.map(u => `<span class="mono">${esc(u)}</span>`).join("<br>")}</td></tr>`).join("")}
          </tbody></table></div>
          ${r.narrowed.length ? `<h3 class="subhead">Narrowed</h3><ul class="plain-list">${r.narrowed.map(n => `<li><span class="mono">${esc(n.pattern)}</span> on <span class="mono">${esc(n.resources.join(", "))}</span> → only <span class="mono">${n.to.map(esc).join(", ")}</span>, only on the resources actually used</li>`).join("")}</ul>` : ""}
        </section>
        <section class="panel"><h2>Proposed ${esc(r.format)}</h2>
          <p class="panel-note">Exactly the actions and resources seen in the logs.</p>
          <pre class="code">${esc(json)}</pre>
          <div class="fix-actions">
            ${C().can("admin") ? `<button type="button" class="btn" id="lp-apply">Apply to ${esc(r.principal.name)}</button>` : `<span class="mini">Only admins can apply policies.</span>`}
            <a class="btn btn-ghost" download="${esc(r.principal.name)}-least-privilege.json" href="data:application/json;charset=utf-8,${encodeURIComponent(json)}">Download JSON</a>
          </div>
        </section>
      </div>`;
    const ap = C().$("#lp-apply");
    if (ap) ap.onclick = async () => {
      ap.disabled = true; ap.textContent = "Applying and re-scanning…";
      try {
        const out = await C().api("/api/least-privilege/apply", { method: "POST", body: JSON.stringify({ approve: true, id: r.principal.id }) });
        cache.fixplan = null;
        await C().refreshAfter(out.result);
        C().banner("good", C().deltaHtml(out.result.delta, `Least-privilege ${r.format} applied to ${r.principal.name}.`));
        queryLP();
      } catch (e) { ap.disabled = false; ap.textContent = "Apply"; C().banner("warn", esc(e.message)); }
    };
  }

  /* ---------------- approvals ---------------- */
  async function loadApprovals() {
    const esc = C().esc;
    let rows;
    try { rows = await C().api("/api/requests"); } catch (e) { return; }
    const two = C().S.status && C().S.status.settings && C().S.status.settings.two_person_rule;
    const me = C().S.me.username;
    const cls = { pending: "pill-inject", applied: "pill-fix", rejected: "pill-fail", failed: "pill-fail", stale: "" };
    C().$("#approvals-body").innerHTML = rows.map(r => {
      const own = two && r.requestedBy === me;
      const actions = r.status === "pending" && C().can("admin")
        ? (own ? `<span class="mini">Two-person rule: someone else must approve</span>`
          : `<button type="button" class="btn btn-sm" data-approve="${r.id}">Approve &amp; apply</button> <button type="button" class="btn btn-ghost btn-sm" data-reject="${r.id}">Reject</button>`)
        : "";
      return `<tr><td class="seen">${esc(C().fmtTime(r.ts))}<span class="fr">by ${esc(r.requestedBy)}</span></td>
        <td>${sevTag(r.severity)} <button type="button" class="link-btn" data-finding="${esc(r.findingId)}">${esc(r.title)}</button><span class="fr">${esc(r.rule)} · ${esc(r.findingId)}${r.note ? " · " + esc(r.note) : ""}</span></td>
        <td>${pill(r.status, cls[r.status] || "")}${r.decidedBy ? `<span class="fr">${esc(r.decidedBy)} · ${esc(C().fmtTime(r.decidedAt))}</span>` : ""}${r.result ? `<span class="fr">${esc(r.result)}</span>` : ""}</td>
        <td>${actions}</td></tr>`;
    }).join("");
    C().$("#approvals-empty").hidden = rows.length > 0;
    C().$$("[data-approve]").forEach(b => b.onclick = () => decide(b.dataset.approve, "approve", b));
    C().$$("[data-reject]").forEach(b => b.onclick = () => decide(b.dataset.reject, "reject", b));
  }

  async function decide(id, what, btn) {
    btn.disabled = true; btn.textContent = what === "approve" ? "Applying…" : "Rejecting…";
    try {
      const out = await C().api(`/api/requests/${id}/${what}`, { method: "POST", body: "{}" });
      if (out.result) { await C().refreshAfter(out.result); }
      C().banner(what === "approve" ? "good" : "warn", what === "approve" && out.result
        ? C().deltaHtml(out.result.delta, `Request #${id} approved and applied.`) : `Request #${id} ${out.request.status}.`);
    } catch (e) { C().banner("warn", C().esc(e.message)); }
    loadApprovals(); refreshBadges();
  }

  /* ---------------- compliance ---------------- */
  function renderCompliance() {
    const esc = C().esc, res = C().S.result;
    if (!res) return;
    const fws = res.compliance || [];
    C().$("#compliance-body").innerHTML = `<div class="kpis kpis-3">${fws.map(fw => `<div class="kpi kpi-score"><span class="kpi-label">${esc(fw.name)}</span>
        <span class="kpi-value">${fw.percent}<small>%</small></span><span class="kpi-note">${fw.passed} of ${fw.total} controls pass</span>
        <div class="meter"><span style="width:${fw.percent}%"></span></div></div>`).join("")}</div>` +
      fws.map(fw => `<section class="panel compliance-fw"><h2>${esc(fw.name)}${fw.provider ? ` <span class="path-len">${C().CLOUD_LABEL[fw.provider]} only</span>` : ""}</h2>
        <div class="table-wrap flat"><table class="findings"><thead><tr><th>Control</th><th>Status</th><th>Open findings</th></tr></thead><tbody>
        ${fw.controls.map(c => `<tr><td><span class="mono">${esc(c.id)}</span> ${esc(c.title)}<span class="fr">rules: ${c.rules.map(esc).join(", ")}</span></td>
          <td>${c.status === "pass" ? pill("Pass", "pill-fix") : pill("Fail", "pill-fail")}</td>
          <td>${c.findings.map(fchip).join(" ") || '<span class="fr">none</span>'}</td></tr>`).join("")}
        </tbody></table></div></section>`).join("");
  }

  /* ---------------- alerts ---------------- */
  async function loadAlerts() {
    const esc = C().esc;
    let rows;
    try { rows = await C().api("/api/alerts"); } catch { return; }
    const cls = { guardrail: "pill-fix", new_finding: "pill-fail", new_path: "pill-fail", anomaly: "pill-fail", approval: "pill-inject", test: "" };
    C().$("#alerts-body").innerHTML = rows.map(a => `<tr class="${a.read ? "" : "unread"}">
      <td class="seen">${esc(C().fmtTime(a.ts))}</td><td>${pill(a.kind.replace("_", " "), cls[a.kind] || "")}</td>
      <td>${sevTag(a.severity)} ${a.findingId ? `<button type="button" class="link-btn" data-finding="${esc(a.findingId)}">${esc(a.title)}</button>` : `<b>${esc(a.title)}</b>`}
        <span class="fr wrap">${esc(a.detail)}</span>${a.webhook ? `<span class="fr">webhook: ${esc(a.webhook)}</span>` : ""}</td></tr>`).join("");
    C().$("#alerts-empty").hidden = rows.length > 0;
    if (rows.some(a => !a.read)) { await C().api("/api/alerts/read", { method: "POST", body: "{}" }); refreshBadges(); }
  }

  /* ---------------- settings ---------------- */
  async function loadSettings() {
    const esc = C().esc, admin = C().can("admin");
    let s;
    try { s = await C().api("/api/settings"); } catch (e) { return err(C().$("#settings-body"), e); }
    cache.settings = s;
    const st = C().S.status || {};
    const fixable = C().S.rules.filter(r => r.autoFix);
    const dis = admin ? "" : "disabled";
    C().$("#settings-body").innerHTML = `
      ${admin ? "" : `<p class="mini">Read only: only admins can change settings.</p>`}
      <div class="overview-grid">
        <section class="panel"><h2>Scheduled scans</h2>
          <p class="panel-note">A background scheduler re-scans both clouds on this interval, so drift is caught without anyone clicking.</p>
          <select id="set-interval" ${dis}>${[[0, "Off"], [1, "Every minute (demo)"], [5, "Every 5 minutes"], [15, "Every 15 minutes"], [60, "Every hour"], [1440, "Daily"]]
            .map(([v, l]) => `<option value="${v}" ${+s.scan_interval_min === v ? "selected" : ""}>${l}</option>`).join("")}</select>
          <h2 class="section-h">Two-person rule</h2>
          <label class="check"><input type="checkbox" id="set-two" ${s.two_person_rule ? "checked" : ""} ${dis}>
            <span>Every fix must be requested by one person and approved by a different admin.</span></label>
          <h2 class="section-h">Alert webhook</h2>
          <p class="panel-note">Slack, Teams or any URL that accepts a JSON POST <code>{"text": "..."}</code>.</p>
          <input type="url" id="set-webhook" placeholder="https://hooks.slack.com/services/…" value="${esc(s.webhook_url)}" ${dis}>
          ${admin ? `<div class="fix-actions"><button type="button" class="btn btn-ghost btn-sm" id="set-test">Send a test alert</button></div>` : ""}
          <h2 class="section-h">Mode</h2>
          <p class="panel-note">${st.mode === "demo" ? "Demo cloud (simulated AWS + Azure in real API format)." : "Live: real AWS + Azure accounts."}
            Live auto-fix is <b>${st.liveFixEnabled ? "enabled" : "disabled"}</b> (CLOUDSENTRY_ALLOW_LIVE_FIX).</p>
        </section>
        <section class="panel"><h2>Guardrails (auto-remediation)</h2>
          <p class="panel-note">Findings from these rules are fixed automatically the moment a scan sees them, with no approval step, and the change is logged. Use for issues that must never stay open, like public data.</p>
          <div class="guard-list">${fixable.map(r => `<label class="check"><input type="checkbox" value="${esc(r.id)}" ${s.guardrails.includes(r.id) ? "checked" : ""} ${dis}>
            <span><b class="mono">${esc(r.id)}</b> ${esc(r.title)} ${sevTag(r.default_severity)}</span></label>`).join("")}</div>
        </section>
      </div>
      ${admin ? `<div class="fix-actions"><button type="button" class="btn btn-lg" id="set-save">Save settings</button><span class="mini" id="set-msg"></span></div>` : ""}`;
    if (!admin) return;
    C().$("#set-save").onclick = async () => {
      const body = { scan_interval_min: +C().$("#set-interval").value, two_person_rule: C().$("#set-two").checked,
        webhook_url: C().$("#set-webhook").value.trim(), guardrails: C().$$(".guard-list input:checked").map(i => i.value) };
      try {
        await C().api("/api/settings", { method: "POST", body: JSON.stringify(body) });
        C().S.status = await C().api("/api/status");
        C().$("#set-msg").textContent = "Saved.";
      } catch (e) { C().$("#set-msg").textContent = e.message; }
    };
    C().$("#set-test").onclick = async () => {
      try { await C().api("/api/settings/test-alert", { method: "POST", body: "{}" }); C().$("#set-msg").textContent = "Test alert raised (see Alerts)."; refreshBadges(); }
      catch (e) { C().$("#set-msg").textContent = e.message; }
    };
  }

  /* ---------------- wiring ---------------- */
  function onRoute(view) {
    current = view;
    if (!C() || !C().S.me) return;
    if (view === "fixplan") loadFixPlan();
    if (view === "access") loadAccess();
    if (view === "leastpriv") loadLP();
    if (view === "approvals") loadApprovals();
    if (view === "compliance") renderCompliance();
    if (view === "alerts") loadAlerts();
    if (view === "settings") loadSettings();
  }

  function renderAll() {  // a new scan arrived: drop cached analysis and refresh the open page
    cache.fixplan = null; cache.catalogue = null; cache.lpList = null;
    if (["fixplan", "access", "leastpriv", "compliance", "approvals", "alerts"].includes(current)) onRoute(current);
    refreshBadges();
  }

  function init() {
    const btn = C().$("#btn-export"), pop = C().$("#export-pop");
    btn.onclick = e => { e.stopPropagation(); pop.hidden = !pop.hidden; btn.setAttribute("aria-expanded", String(!pop.hidden)); };
    document.addEventListener("click", e => { if (!e.target.closest("#export-menu")) { pop.hidden = true; btn.setAttribute("aria-expanded", "false"); } });
    C().$$('input[name="access-mode"]').forEach(r => r.onchange = () => loadAccess());
    C().$("#access-select").onchange = queryAccess;
    C().$("#lp-select").onchange = queryLP;
    badges(C().S.status || {});
    onRoute(location.hash.slice(1) || "overview");
  }

  window.CSX = { init, renderAll, onRoute, badges, refreshBadges };
})();
