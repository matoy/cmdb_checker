const state = {
  activeTab: "overview",
  relSubtab: "lc",
  unusedSubtab: "all",
  ovPage: 1,
  lcPage: 1,
  rlPage: 1,
  dupPage: 1,
  unPage: 1,
  pageSize: 80,
  dupPageSize: 40,
  remediatedCis: {},
  remediatedRels: {},
  expandedDupGroups: new Set(),
  expandedIslands: new Set(),
  pendingReq: null,
  lastPlan: null,
  ciPickers: {},
  sgGroups: null,
  sgGroupsLoading: null,
  sel: { lc: new Map(), rl: new Map(), un: new Map(), dup: new Map() },
  sort: { ov: null, sg: null, lc: null, rl: null, un: null, dupm: null, isl: null },
  pageKeys: { lc: [], rl: [], un: [], dup: [] },
  dirtyTabs: new Set(["overview", "relations", "duplicates", "unused"]),
  bulk: null,
  remConfirmHandler: null,
  restoringHash: false,
  delegationBound: false,
};

function debounce(fn, delayMs = 150) {
  let timer = null;
  const wrapped = (...args) => {
    if (timer !== null) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      fn(...args);
    }, delayMs);
  };
  wrapped.cancel = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };
  return wrapped;
}

const debouncedSearch = {
  ov: debounce(() => { state.ovPage = 1; renderOverviewTables(); syncUrlHash(); }, 150),
  lc: debounce(() => { state.lcPage = 1; renderLifecycleTable(); syncUrlHash(); }, 150),
  rl: debounce(() => { state.rlPage = 1; renderRelationsTable(); syncUrlHash(); }, 150),
  dup: debounce(() => { state.dupPage = 1; renderDuplicatesTab(); syncUrlHash(); }, 150),
  un: debounce(() => { state.unPage = 1; renderUnusedTable(); syncUrlHash(); }, 150),
};

function onSearchInput(section) {
  const fn = debouncedSearch[section];
  if (fn) fn();
}

function buildSearchIndexes() {
  for (const r of DATA.multi_anomalies || []) {
    r._hay = `${r.ci_name} ${r.ci_sys_id} ${r.support_group} ${r.combined_recommendation} ${r.axes_impacted}`.toLowerCase();
  }
  if (DATA.relations) {
    for (const f of DATA.relations.lifecycle_findings || []) {
      f._hay = `${f.finding_id} ${f.rule_id} ${f.ci_name} ${f.support_group} ${f.detail} ${f.related_retired_names}`.toLowerCase();
    }
    for (const f of DATA.relations.relation_findings || []) {
      f._hay = `${f.finding_id} ${f.rule_id} ${f.parent_name} ${f.child_name} ${f.actual_type} ${f.detail}`.toLowerCase();
    }
  }
  if (DATA.duplicates) {
    for (const g of DATA.duplicates.enriched_groups || []) {
      g._hay = `${g.group_id} ${g.canonical_app} ${g.rationale} ${(g.members || []).map((m) => m.name + " " + m.support_group).join(" ")}`.toLowerCase();
    }
  }
  if (DATA.unused) {
    for (const r of DATA.unused.rows || []) {
      r._hay = `${r.name} ${r.sys_id} ${r.sys_class_name} ${r.support_group} ${r.cluster_id} ${r.rationale}`.toLowerCase();
    }
  }
}

function openDialog(id) {
  const dlg = document.getElementById(id);
  if (!dlg || dlg.open) return;
  if (typeof dlg.showModal === "function") dlg.showModal();
  else dlg.setAttribute("open", "");
}

function closeDialog(id) {
  const dlg = document.getElementById(id);
  if (!dlg || !dlg.open) return;
  if (typeof dlg.close === "function") dlg.close();
  else dlg.removeAttribute("open");
}

function isDialogOpen(id) {
  const dlg = document.getElementById(id);
  return Boolean(dlg && dlg.open);
}

function setupDialogLightDismissFallback() {
  if (typeof document === "undefined" || typeof HTMLDialogElement === "undefined") return;
  if ("closedBy" in HTMLDialogElement.prototype) return;
  const outside = (e, dialog) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e, dialog); });
    dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e, dialog)) dialog.close(); });
  }
}

function esc(v) {
  return String(v == null ? "" : v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function ciLink(name, url) {
  const txt = esc(name || "(unnamed)");
  if (url) {
    return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${txt}</a>`;
  }
  return txt;
}

function sevBadge(sev) {
  const s = (sev || "").toLowerCase();
  const cls = s === "critical" ? "b-crit" : (s === "high" ? "b-high" : (s === "medium" ? "b-med" : "b-info"));
  return `<span class="badge ${cls}">${esc(sev)}</span>`;
}

function toneClass(tone) {
  if (tone === "crit") return "b-crit";
  if (tone === "high") return "b-high";
  if (tone === "med") return "b-med";
  if (tone === "master") return "b-master";
  if (tone === "ok") return "b-ok";
  return "b-info";
}

function renderRemediatedBadgeForCi(sysId) {
  const rem = state.remediatedCis[sysId];
  if (!rem) return "";
  const cls = rem.dry_run ? "b-rem-dry" : "b-rem-live";
  const prefix = rem.dry_run ? "Simulated" : "Applied";
  return `<span class="badge ${cls}">${prefix}: ${esc(rem.effect || "ok")}</span>`;
}

function renderRemediatedBadgeForRel(relSysId) {
  const rem = state.remediatedRels[relSysId];
  if (!rem) return "";
  const cls = rem.dry_run ? "b-rem-dry" : "b-rem-live";
  const prefix = rem.dry_run ? "Simulated" : "Applied";
  return `<span class="badge ${cls}">${prefix}: ${esc(rem.effect || "ok")}</span>`;
}

function renderCrossBadges(sysId, excludeAxis) {
  const badges = (DATA.badges_by_ci && DATA.badges_by_ci[sysId]) || [];
  const remHtml = renderRemediatedBadgeForCi(sysId);
  const parts = [];
  if (remHtml) parts.push(remHtml);
  for (const b of badges) {
    if (excludeAxis && b.axis === excludeAxis) continue;
    parts.push(
      `<span class="badge ${toneClass(b.tone)} badge-link" data-action="switch-tab" data-tab="${esc(b.tab)}">${esc(b.label)}</span>`
    );
  }
  return parts.join(" ");
}

function isMultiAnomalyCi(sysId) {
  if (!sysId || !DATA.multi_anomalies) return false;
  return DATA.multi_anomalies.some((m) => m.ci_sys_id === sysId);
}

// =========================================================================
// COLUMN SORTING (click a header: first direction -> reverse -> original order)
// =========================================================================
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
function sevRank(s) {
  const k = String(s || "").toLowerCase();
  return k in SEV_RANK ? SEV_RANK[k] : -1;
}
function crossCount(sysId, excludeAxis) {
  const badges = (DATA.badges_by_ci && DATA.badges_by_ci[sysId]) || [];
  const n = badges.filter((b) => !excludeAxis || b.axis !== excludeAxis).length;
  return n + (state.remediatedCis[sysId] ? 1 : 0);
}

const SORT_ACCESSORS = {
  ov: {
    score: (r) => r.cross_priority_score,
    axes: (r) => r.axes_count,
    ci: (r) => r.ci_name,
    status: (r) => r.operational_status,
    sg: (r) => r.support_group,
    signals: (r) => [r.relations_summary, r.duplicates_summary, r.unused_summary].filter(Boolean).length,
    reco: (r) => r.combined_recommendation,
    state: (r) => (state.remediatedCis[r.ci_sys_id] ? 1 : 0),
  },
  sg: {
    sg: (g) => g.support_group,
    total: (g) => g.total_cis_impacted,
    crit: (g) => g.critical_count,
    multi: (g) => g.multi_anomaly_count,
    lc: (g) => g.lifecycle_count,
    rel: (g) => g.relations_count,
    dup: (g) => g.duplicates_count,
    cand: (g) => g.unused_candidates_count,
    iso: (g) => g.unused_isolated_used_count,
  },
  lc: {
    id: (f) => f.finding_id,
    sev: (f) => sevRank(f.severity),
    ci: (f) => f.ci_name,
    cls: (f) => [f.ci_class_label, f.operational_status],
    sg: (f) => f.support_group,
    links: (f) => [Number(f.related_active_count) || 0, Number(f.related_retired_count) || 0],
    detail: (f) => f.detail,
    corr: (f) => crossCount(f.ci_sys_id, "relations"),
  },
  rl: {
    id: (f) => f.finding_id,
    sev: (f) => sevRank(f.severity),
    parent: (f) => [f.parent_name, f.child_name],
    type: (f) => f.actual_type,
    expected: (f) => f.expected_rule,
    detail: (f) => f.detail,
  },
  un: {
    verdict: (r) => [r.verdict, -(Number(r.retirement_score) || 0)],
    ci: (r) => r.name,
    status: (r) => [r.operational_status, r.install_status],
    rels: (r) => [Number(r.active_rel_count) || 0, Number(r.retired_rel_count) || 0],
    tickets: (r) => [Number(r.recent_ticket_count) || 0, Number(r.open_ticket_count) || 0],
    sg: (r) => r.support_group,
    rationale: (r) => r.rationale,
    corr: (r) => crossCount(r.sys_id, "unused"),
  },
  dupm: {
    ci: (m) => m.name,
    cls: (m) => m.sys_class_name,
    status: (m) => m.operational_status,
    score: (m) => m.master_score,
    sg: (m) => m.support_group,
    action: (m) => m.recommended_action,
    corr: (m) => crossCount(m.sys_id, "duplicates"),
  },
  isl: {
    ci: (m) => m.name,
    cls: (m) => m.sys_class_name,
    status: (m) => m.operational_status,
    score: (m) => m.retirement_score,
  },
};

const SORT_RERENDER = {
  ov: () => { state.ovPage = 1; renderOverviewTables(); },
  sg: () => renderOverviewTables(),
  lc: () => { state.lcPage = 1; renderLifecycleTable(); },
  rl: () => { state.rlPage = 1; renderRelationsTable(); },
  un: () => { state.unPage = 1; renderUnusedTable(); },
  dupm: () => renderDuplicatesTab(),
  isl: () => renderIslandsTab(),
};

function _isEmptySortVal(v) {
  return v == null || v === "" || (typeof v === "number" && Number.isNaN(v));
}
function _compareScalar(a, b) {
  const ea = _isEmptySortVal(a);
  const eb = _isEmptySortVal(b);
  if (ea || eb) return ea === eb ? 0 : (ea ? 1 : -1);
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), "en", { numeric: true, sensitivity: "base" });
}

function sortRows(table, rows) {
  const s = state.sort[table];
  if (!s || !s.key) return rows;
  const acc = SORT_ACCESSORS[table] && SORT_ACCESSORS[table][s.key];
  if (!acc) return rows;
  const dir = s.dir === "desc" ? -1 : 1;
  return rows
    .map((r, i) => {
      const v = acc(r);
      return { r, i, v: Array.isArray(v) ? v : [v] };
    })
    .sort((a, b) => {
      const len = Math.max(a.v.length, b.v.length);
      for (let k = 0; k < len; k++) {
        const ea = _isEmptySortVal(a.v[k]);
        const eb = _isEmptySortVal(b.v[k]);
        // Empty values always sink to the bottom, whatever the direction.
        if (ea || eb) {
          if (ea === eb) continue;
          return ea ? 1 : -1;
        }
        const c = _compareScalar(a.v[k], b.v[k]);
        if (c) return c * dir;
      }
      return a.i - b.i;
    })
    .map((x) => x.r);
}

function sortThAttrs(table, key, firstDir) {
  const s = state.sort[table];
  const cls = s && s.key === key ? ` class="sort-${s.dir}" aria-sort="${s.dir === "desc" ? "descending" : "ascending"}"` : "";
  return `data-sort="${table}:${key}"${firstDir ? ` data-sort-first="${firstDir}"` : ""}${cls}`;
}

function updateSortHeaders() {
  document.querySelectorAll("th[data-sort]").forEach((th) => {
    const [table, key] = th.dataset.sort.split(":");
    const s = state.sort[table];
    const active = s && s.key === key;
    th.classList.toggle("sort-asc", !!active && s.dir === "asc");
    th.classList.toggle("sort-desc", !!active && s.dir === "desc");
    if (active) th.setAttribute("aria-sort", s.dir === "desc" ? "descending" : "ascending");
    else th.removeAttribute("aria-sort");
    th.title = "Click to sort";
  });
}

function toggleSort(table, key, firstDir) {
  const first = firstDir === "desc" ? "desc" : "asc";
  const other = first === "asc" ? "desc" : "asc";
  const cur = state.sort[table];
  if (!cur || cur.key !== key) state.sort[table] = { key, dir: first };
  else if (cur.dir === first) state.sort[table] = { key, dir: other };
  else state.sort[table] = null;
  const rerender = SORT_RERENDER[table];
  if (rerender) rerender();
  updateSortHeaders();
}

if (typeof document !== "undefined") {
  document.addEventListener("click", (ev) => {
    const th = ev.target.closest && ev.target.closest("th[data-sort]");
    if (!th || ev.target.closest("input, button, a, select")) return;
    const [table, key] = th.dataset.sort.split(":");
    toggleSort(table, key, th.dataset.sortFirst);
  });
}

function downloadCsv(filename, headers, rows) {
  const sep = ";";
  const escapeCell = (val) => {
    const s = String(val == null ? "" : val).replace(/\r?\n/g, " ");
    if (s.includes(sep) || s.includes('"')) return `"${s.replace(/"/g, '""')}"`;
    return s;
  };
  const lines = [headers.map(escapeCell).join(sep)];
  for (const r of rows) {
    lines.push(headers.map((h) => escapeCell(r[h])).join(sep));
  }
  const blob = new Blob(["\uFEFF" + lines.join("\r\n")], { type: "text/csv;charset=utf-8;" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

function renderPagination(elId, total, page, pageSize, section) {
  const el = document.getElementById(elId);
  if (!el) return;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const cur = Math.min(Math.max(1, page), totalPages);
  const start = total === 0 ? 0 : (cur - 1) * pageSize + 1;
  const end = Math.min(total, cur * pageSize);
  el.innerHTML = `
    <span>Showing ${start}–${end} of ${total}</span>
    <div style="display:flex;gap:6px;align-items:center">
      <button type="button" class="btn-sm" ${cur <= 1 ? "disabled" : ""} data-action="paginate" data-section="${esc(section)}" data-page="${cur - 1}">Previous</button>
      <span>Page ${cur} / ${totalPages}</span>
      <button type="button" class="btn-sm" ${cur >= totalPages ? "disabled" : ""} data-action="paginate" data-section="${esc(section)}" data-page="${cur + 1}">Next</button>
    </div>
  `;
}

function goPage(section, page) {
  const p = Math.max(1, Number(page) || 1);
  if (section === "ov") { state.ovPage = p; renderOverviewTables(); }
  else if (section === "lc") { state.lcPage = p; renderLifecycleTable(); }
  else if (section === "rl") { state.rlPage = p; renderRelationsTable(); }
  else if (section === "dup") { state.dupPage = p; renderDuplicatesTab(); }
  else if (section === "un") { state.unPage = p; renderUnusedTable(); }
}

function switchTab(tabId) {
  state.activeTab = tabId;
  document.querySelectorAll(".nav-tab").forEach((b) => {
    const active = b.dataset.tab === tabId;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + tabId));
  if (state.dirtyTabs.has(tabId)) {
    renderTab(tabId);
    updateSortHeaders();
  }
  if (typeof syncUrlHash === "function") syncUrlHash();
}

function renderTab(tabId) {
  state.dirtyTabs.delete(tabId);
  if (tabId === "overview") renderOverview();
  else if (tabId === "relations") renderRelationsTab();
  else if (tabId === "duplicates") renderDuplicatesTab();
  else if (tabId === "unused") renderUnusedTab();
}

function switchRelSubtab(sub) {
  state.relSubtab = sub;
  document.getElementById("sub-rel-lc").classList.toggle("active", sub === "lc");
  document.getElementById("sub-rel-rel").classList.toggle("active", sub === "rel");
  document.getElementById("rel-lc-card").style.display = sub === "lc" ? "" : "none";
  document.getElementById("rel-rel-card").style.display = sub === "rel" ? "" : "none";
  if (typeof syncUrlHash === "function") syncUrlHash();
}

function switchUnusedSubtab(sub) {
  state.unusedSubtab = sub;
  document.getElementById("sub-un-all").classList.toggle("active", sub === "all");
  document.getElementById("sub-un-isl").classList.toggle("active", sub === "isl");
  document.getElementById("un-all-card").style.display = sub === "all" ? "" : "none";
  document.getElementById("un-isl-card").style.display = sub === "isl" ? "" : "none";
  if (typeof syncUrlHash === "function") syncUrlHash();
}

function jumpToSupportGroup(sg) {
  const cleanSg = sg || "(Unassigned)";
  if (DATA.relations) {
    setMultiSelectValues("lc-sg", [cleanSg]);
    setMultiSelectValues("rl-sg", [cleanSg]);
    state.lcPage = 1;
    state.rlPage = 1;
  }
  if (DATA.duplicates) {
    setMultiSelectValues("dup-sg", [cleanSg]);
    state.dupPage = 1;
  }
  if (DATA.unused) {
    setMultiSelectValues("un-sg", [cleanSg]);
    state.unPage = 1;
  }
  setMultiSelectValues("ov-sg", [cleanSg]);
  state.ovPage = 1;
  renderAllTabs();
  syncUrlHash();
}

// =========================================================================
// TAB 1 RENDERING: GLOBAL SUMMARY
// =========================================================================
function renderOverview() {
  const h = DATA.health || { global_score: 100, grade: "A", axes: {} };
  const colorForScore = (s) => (s >= 90 ? "var(--ok)" : (s >= 75 ? "var(--info)" : (s >= 60 ? "var(--med)" : (s >= 45 ? "var(--high)" : "var(--crit)"))));
  let axesHtml = "";
  for (const [, ax] of Object.entries(h.axes || {})) {
    const col = colorForScore(ax.score);
    axesHtml += `
      <div class="axis-row">
        <div class="axis-head">
          <span>${esc(ax.label)}</span>
          <span style="color:${col}">${ax.score} / 100 (${esc(ax.grade)})</span>
        </div>
        <div class="axis-bar"><div class="axis-fill" style="width:${ax.score}%;background:${col}"></div></div>
        <div class="axis-formula">${esc(ax.formula)}</div>
      </div>
    `;
  }
  document.getElementById("health-panel").innerHTML = `
    <div class="health-score-box">
      <div class="kpi-label">CMDB Health Score</div>
      <div class="health-num" style="color:${colorForScore(h.global_score)}">${h.global_score}</div>
      <div class="health-grade grade-${esc(h.grade)}">Grade ${esc(h.grade)}</div>
      <div class="kpi-sub" style="margin-top:8px">${DATA.meta.total_cis} collected CIs • ${DATA.meta.kept_relations} relationships</div>
    </div>
    <div>${axesHtml || '<div class="muted">No active axis.</div>'}</div>
  `;

  const kpis = [];
  kpis.push({
    label: "Multi-anomaly CIs (≥ 2 axes)",
    value: (DATA.multi_anomalies || []).length,
    sub: "Cross-audit remediation priority",
    tab: "overview",
  });
  if (DATA.relations) {
    const lc = DATA.relations.lifecycle_stats || {};
    const rl = DATA.relations.rel_stats || {};
    kpis.push({
      label: "Lifecycle, Field & Structure (LC-* / FLD-* / STR-*)",
      value: lc.lifecycle_core_findings || 0,
      sub: `${lc.distinct_core_impacted_cis || 0} distinct CIs`,
      tab: "relations",
    });
    kpis.push({
      label: "cmdb_rel_ci Compliance",
      value: `${rl.compliance_rate_pct ?? 100}%`,
      sub: `${rl.total_relation_findings || 0} non-conformity(ies)`,
      tab: "relations",
    });
  }
  if (DATA.duplicates) {
    const ds = DATA.duplicates.stats || {};
    kpis.push({
      label: "Duplicate Groups",
      value: ds.total_groups || 0,
      sub: `${ds.total_impacted_cis || 0} CIs involved • ${(ds.missing_csdm_relations || []).length} missing CSDM links`,
      tab: "duplicates",
    });
  }
  if (DATA.unused) {
    const us = DATA.unused.stats || {};
    kpis.push({
      label: "Retirement Candidates",
      value: us.candidates_count || 0,
      sub: `out of ${us.total_cis || 0} CIs • ${us.islands_count || 0} inactive island(s)`,
      tab: "unused",
    });
  }
  document.getElementById("overview-kpis").innerHTML = kpis
    .map(
      (k) => `
    <div class="kpi-card clickable" data-action="switch-tab" data-tab="${esc(k.tab)}">
      <div class="kpi-label">${esc(k.label)}</div>
      <div class="kpi-value">${esc(k.value)}</div>
      <div class="kpi-sub">${esc(k.sub)}</div>
    </div>`
    )
    .join("");

  renderOverviewTables();
}

function getFilteredMultiAnomalies(updateCounts = false) {
  const q = (document.getElementById("ov-search").value || "").trim().toLowerCase();
  const basePredicate = q
    ? (r) => (r._hay || `${r.ci_name} ${r.ci_sys_id} ${r.support_group} ${r.combined_recommendation} ${r.axes_impacted}`.toLowerCase()).includes(q)
    : null;
  return filterWithFacets(
    DATA.multi_anomalies || [],
    basePredicate,
    [
      { id: "ov-sg", getValues: (r) => r.support_group || "(Unassigned)", selected: getMultiSelectValues("ov-sg") },
      { id: "ov-cls", getValues: (r) => r.sys_class_name, selected: getMultiSelectValues("ov-cls") },
      { id: "ov-axes", getValues: (r) => String(r.axes_count), selected: getMultiSelectValues("ov-axes") },
    ],
    updateCounts
  );
}

function renderOverviewTables() {
  const rows = sortRows("ov", getFilteredMultiAnomalies(true));
  const start = (state.ovPage - 1) * state.pageSize;
  const slice = rows.slice(start, start + state.pageSize);
  const tbody = document.getElementById("ov-multi-body");
  if (!slice.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-msg">No multi-anomaly CIs found for these filters.</td></tr>';
  } else {
    tbody.innerHTML = slice
      .map((r) => {
        const sigParts = [];
        if (r.relations_summary) sigParts.push(`<div><strong>Rel:</strong> ${esc(r.relations_summary)}</div>`);
        if (r.duplicates_summary) sigParts.push(`<div><strong>Dup:</strong> ${esc(r.duplicates_summary)}</div>`);
        if (r.unused_summary) sigParts.push(`<div><strong>Usage:</strong> ${esc(r.unused_summary)}</div>`);
        const remState = renderRemediatedBadgeForCi(r.ci_sys_id) || '<span class="muted">Pending</span>';
        return `<tr>
          <td><span class="badge ${r.cross_priority_score >= 75 ? "b-crit" : (r.cross_priority_score >= 55 ? "b-high" : "b-med")}">${r.cross_priority_score}</span></td>
          <td><strong>${r.axes_count}</strong><div class="muted">${esc(r.axes_impacted)}</div></td>
          <td><strong>${ciLink(r.ci_name, r.snow_url)}</strong><div class="muted">${esc(r.sys_class_name)}</div></td>
          <td>${esc(r.operational_status)}</td>
          <td>${esc(r.support_group || "—")}</td>
          <td>${sigParts.join("")}</td>
          <td>${esc(r.combined_recommendation)}</td>
          <td>${remState}</td>
        </tr>`;
      })
      .join("");
  }
  renderPagination("ov-multi-pag", rows.length, state.ovPage, state.pageSize, "ov");

  const sgBody = document.getElementById("ov-sg-body");
  const sgs = sortRows("sg", DATA.support_groups || []);
  if (!sgs.length) {
    sgBody.innerHTML = '<tr><td colspan="9" class="empty-msg">No anomalies aggregated by Support Group.</td></tr>';
  } else {
    sgBody.innerHTML = sgs
      .slice(0, 100)
      .map(
        (g) => `<tr>
        <td><a href="#" data-action="jump-sg" data-sg="${esc(g.support_group)}"><strong>${esc(g.support_group)}</strong></a></td>
        <td><strong>${g.total_cis_impacted}</strong></td>
        <td>${g.critical_count ? `<span class="badge b-crit">${g.critical_count}</span>` : "0"}</td>
        <td>${g.multi_anomaly_count ? `<span class="badge b-high">${g.multi_anomaly_count}</span>` : "0"}</td>
        <td>${g.lifecycle_count}</td>
        <td>${g.relations_count}</td>
        <td>${g.duplicates_count}</td>
        <td>${g.unused_candidates_count}</td>
        <td>${g.unused_isolated_used_count}</td>
      </tr>`
      )
      .join("");
  }
}

// =========================================================================
// TAB 2 RENDERING: RELATIONS & LIFECYCLE
// =========================================================================
function renderRelationsTab() {
  if (!DATA.relations) return;
  const lc = DATA.relations.lifecycle_stats || {};
  const rl = DATA.relations.rel_stats || {};
  document.getElementById("rel-kpis").innerHTML = `
    <div class="kpi-card clickable" data-action="switch-rel-subtab" data-subtab="lc"><div class="kpi-label">Lifecycle, Field &amp; Structure Checks (LC-* / FLD-* / STR-*)</div><div class="kpi-value">${lc.lifecycle_core_findings || 0}</div><div class="kpi-sub">${lc.distinct_core_impacted_cis || 0} distinct CIs</div></div>
    <div class="kpi-card clickable" data-action="switch-rel-subtab" data-subtab="lc"><div class="kpi-label">Structure Checks (STR-*)</div><div class="kpi-value">${lc.structure_check_findings || 0}</div><div class="kpi-sub">Missing parent / child or non-allowed links</div></div>
    <div class="kpi-card clickable" data-action="switch-rel-subtab" data-subtab="rel"><div class="kpi-label">Non-Conformant Relations</div><div class="kpi-value">${rl.total_relation_findings || 0}</div><div class="kpi-sub">out of ${rl.evaluated_in_scope_relations || 0} evaluated</div></div>
    <div class="kpi-card"><div class="kpi-label">Schema Compliance Rate</div><div class="kpi-value">${rl.compliance_rate_pct ?? 100}%</div><div class="kpi-sub">${rl.duplicate_relations || 0} duplicate cmdb_rel_ci link(s)</div></div>
  `;
  renderLifecycleTable();
  renderRelationsTable();
}

function getFilteredLifecycle(updateCounts = false) {
  const list = (DATA.relations && DATA.relations.lifecycle_findings) || [];
  const q = (document.getElementById("lc-search").value || "").trim().toLowerCase();
  const multiOnly = document.getElementById("lc-multi-only").checked;
  const basePredicate = multiOnly || q
    ? (f) => {
        if (multiOnly && !isMultiAnomalyCi(f.ci_sys_id)) return false;
        if (q) {
          const hay = f._hay || `${f.finding_id} ${f.rule_id} ${f.ci_name} ${f.support_group} ${f.detail} ${f.related_retired_names}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      }
    : null;
  return filterWithFacets(
    list,
    basePredicate,
    [
      { id: "lc-sev", getValues: (f) => f.severity, selected: getMultiSelectValues("lc-sev") },
      { id: "lc-rule", getValues: (f) => f.rule_id, selected: getMultiSelectValues("lc-rule") },
      { id: "lc-cls", getValues: (f) => f.ci_class_label, selected: getMultiSelectValues("lc-cls") },
      { id: "lc-sg", getValues: (f) => f.support_group || "(Unassigned)", selected: getMultiSelectValues("lc-sg") },
    ],
    updateCounts
  );
}

function renderLifecycleTable() {
  const rows = sortRows("lc", getFilteredLifecycle(true));
  const slice = rows.slice((state.lcPage - 1) * state.pageSize, state.lcPage * state.pageSize);
  const tbody = document.getElementById("lc-body");
  state.pageKeys.lc = [];
  if (!slice.length) {
    tbody.innerHTML = '<tr><td colspan="10" class="empty-msg">No lifecycle anomalies found.</td></tr>';
  } else {
    tbody.innerHTML = slice
      .map((f) => {
        const selCell = LIVE.enabled
          ? selRowCell("lc", f.finding_id, `${f.finding_id} — ${f.ci_name}`, { module: "relations", finding_id: f.finding_id })
          : "";
        const actBtn = LIVE.enabled
          ? `<td class="col-action"><button type="button" class="btn-sm btn-primary" data-action="open-rel-modal" data-finding-id="${esc(f.finding_id)}">Resolve</button></td>`
          : "";
        return `<tr>
          ${selCell}
          <td><strong>${esc(f.finding_id)}</strong><div class="mono muted">${esc(f.rule_id)}</div></td>
          <td>${sevBadge(f.severity)}<div class="muted">${esc(f.action_type)}</div></td>
          <td><strong>${ciLink(f.ci_name, f.snow_url)}</strong></td>
          <td>${esc(f.ci_class_label)}<div class="muted">${esc(f.operational_status)}</div></td>
          <td>${esc(f.support_group || "—")}</td>
          <td>Active: <strong>${f.related_active_count}</strong> / Retired: <strong>${f.related_retired_count}</strong></td>
          <td><div>${esc(f.detail)}</div><div class="muted">${esc(f.recommended_action)}</div></td>
          <td>${renderCrossBadges(f.ci_sys_id, "relations") || '<span class="muted">—</span>'}</td>
          ${actBtn}
        </tr>`;
      })
      .join("");
  }
  renderPagination("lc-pag", rows.length, state.lcPage, state.pageSize, "lc");
  updateSelUi("lc");
}

function getFilteredRelations(updateCounts = false) {
  const list = (DATA.relations && DATA.relations.relation_findings) || [];
  const q = (document.getElementById("rl-search").value || "").trim().toLowerCase();
  const basePredicate = q
    ? (f) => (f._hay || `${f.finding_id} ${f.rule_id} ${f.parent_name} ${f.child_name} ${f.actual_type} ${f.detail}`.toLowerCase()).includes(q)
    : null;
  return filterWithFacets(
    list,
    basePredicate,
    [
      { id: "rl-sev", getValues: (f) => f.severity, selected: getMultiSelectValues("rl-sev") },
      { id: "rl-rule", getValues: (f) => f.rule_id, selected: getMultiSelectValues("rl-rule") },
      {
        id: "rl-sg",
        getValues: (f) => {
          const rowSgs = [f.parent_support_group, f.child_support_group].filter(Boolean);
          return rowSgs.length ? rowSgs : ["(Unassigned)"];
        },
        selected: getMultiSelectValues("rl-sg"),
      },
    ],
    updateCounts
  );
}

function renderRelationsTable() {
  const rows = sortRows("rl", getFilteredRelations(true));
  const slice = rows.slice((state.rlPage - 1) * state.pageSize, state.rlPage * state.pageSize);
  const tbody = document.getElementById("rl-body");
  state.pageKeys.rl = [];
  if (!slice.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-msg">No relationship non-conformities found.</td></tr>';
  } else {
    tbody.innerHTML = slice
      .map((f) => {
        const remRel = renderRemediatedBadgeForRel(f.rel_sys_id);
        const selCell = !LIVE.enabled
          ? ""
          : f.rule_id === "REL-OUT-OF-SCOPE"
            ? '<td class="col-action col-sel"></td>'
            : selRowCell("rl", f.finding_id, `${f.finding_id} — ${f.parent_name} → ${f.child_name}`, { module: "relations", finding_id: f.finding_id });
        const actBtn = LIVE.enabled
          ? `<td class="col-action"><button type="button" class="btn-sm btn-primary" ${f.rule_id === "REL-OUT-OF-SCOPE" ? "disabled" : ""} data-action="open-rel-modal" data-finding-id="${esc(f.finding_id)}">Resolve</button></td>`
          : "";
        return `<tr>
          ${selCell}
          <td><strong>${esc(f.finding_id)}</strong><div class="mono muted">${esc(f.rule_id)}</div>${remRel}</td>
          <td>${sevBadge(f.severity)}</td>
          <td>
            <div><strong>P:</strong> ${ciLink(f.parent_name, f.parent_snow_url)} <span class="muted">(${esc(f.parent_class_label)})</span></div>
            <div><strong>C:</strong> ${ciLink(f.child_name, f.child_snow_url)} <span class="muted">(${esc(f.child_class_label)})</span></div>
          </td>
          <td>${ciLink(f.actual_type, f.rel_snow_url)}</td>
          <td>${esc(f.expected_rule)}</td>
          <td><div>${esc(f.detail)}</div><div class="muted">${esc(f.recommended_action)}</div></td>
          ${actBtn}
        </tr>`;
      })
      .join("");
  }
  renderPagination("rl-pag", rows.length, state.rlPage, state.pageSize, "rl");
  updateSelUi("rl");
}

// =========================================================================
// TAB 3 RENDERING: APPLICATION DUPLICATES
// =========================================================================
function toggleMissingRels() {
  const el = document.getElementById("dup-missing-list");
  el.style.display = el.style.display === "none" ? "" : "none";
}

function renderDuplicatesTab() {
  if (!DATA.duplicates) return;
  const ds = DATA.duplicates.stats || {};
  const missing = DATA.duplicates.missing_relations || [];
  document.getElementById("dup-kpis").innerHTML = `
    <div class="kpi-card"><div class="kpi-label">Duplicate Groups</div><div class="kpi-value">${ds.total_groups || 0}</div><div class="kpi-sub">${ds.total_impacted_cis || 0} CIs involved</div></div>
    <div class="kpi-card"><div class="kpi-label">Strict Duplicates (Lvl 1)</div><div class="kpi-value">${(ds.by_category || {})["1 - Strict Duplicate / Synonym"] || 0}</div><div class="kpi-sub">Merge / retirement quick-wins</div></div>
    <div class="kpi-card"><div class="kpi-label">Analyzed App CIs</div><div class="kpi-value">${ds.app_relevant_rows || 0}</div><div class="kpi-sub">${ds.excluded_noise_rows || 0} noise excluded • ${ds.clean_csdm_bs_count || 0} clean CSDM BS</div></div>
    <div class="kpi-card"><div class="kpi-label">Missing CSDM Links</div><div class="kpi-value">${missing.length}</div><div class="kpi-sub">BA ↔ BS missing Instantiates</div></div>
  `;

  const banner = document.getElementById("dup-missing-banner");
  if (missing.length) {
    banner.style.display = "";
    document.getElementById("dup-missing-count").textContent = `${missing.length} Business Application ↔ Business Service pair(s) missing a cmdb_rel_ci link.`;
    document.getElementById("dup-missing-list").innerHTML = missing
      .slice(0, 100)
      .map((m) => {
        const ba = (m.bas && m.bas[0]) || {};
        const btn = LIVE.enabled && ba.sys_id && m.bs_sys_id
          ? `<button type="button" class="btn-sm btn-primary" data-action="open-dup-missing-modal" data-bs-id="${esc(m.bs_sys_id)}" data-ba-id="${esc(ba.sys_id)}">Link</button>`
          : "";
        return `<div style="display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-top:1px solid var(--banner-border);gap:8px">
          <span>BA <strong>${ciLink(ba.name || (m.ba_names || []).join(", "), ba.url)}</strong> → BS <strong>${ciLink(m.bs_name, m.bs_url)}</strong> ${renderRemediatedBadgeForCi(m.bs_sys_id)}</span>
          ${btn}
        </div>`;
      })
      .join("");
  } else {
    banner.style.display = "none";
  }

  const groups = getFilteredDuplicateGroups(true);
  const slice = groups.slice((state.dupPage - 1) * state.dupPageSize, state.dupPage * state.dupPageSize);
  const container = document.getElementById("dup-groups-container");
  state.pageKeys.dup = [];
  if (!slice.length) {
    container.innerHTML = '<div class="empty-msg">No duplicate groups match the current filters.</div>';
  } else {
    container.innerHTML = slice
      .map((g) => {
        let grpSelectable = 0;
        let grpSelected = 0;
        const rowsHtml = sortRows("dupm", g.members)
          .map((m) => {
            let selCell = "";
            if (LIVE.enabled) {
              if (m.sys_id) {
                const key = `${g.group_id}::${m.sys_id}`;
                grpSelectable += 1;
                if (state.sel.dup.has(key)) grpSelected += 1;
                selCell = selRowCell("dup", key, `${g.group_id} — ${m.name}`, { module: "duplicates", target_kind: "member", group_id: g.group_id, sys_id: m.sys_id }, g.group_id);
              } else {
                selCell = '<td class="col-action col-sel"></td>';
              }
            }
            const actBtn = LIVE.enabled && m.sys_id
              ? `<td class="col-action"><button type="button" class="btn-sm btn-primary" data-action="open-dup-member-modal" data-group-id="${esc(g.group_id)}" data-ci-id="${esc(m.sys_id)}">Resolve</button></td>`
              : "";
            const masterBadge = m.is_recommended_master ? '<span class="badge b-master">Recommended Master</span>' : "";
            return `<tr>
              ${selCell}
              <td><strong>${ciLink(m.name, m.snow_url)}</strong> ${masterBadge}</td>
              <td>${esc(m.sys_class_name)}</td>
              <td>${esc(m.operational_status)}</td>
              <td><strong>${m.master_score}</strong></td>
              <td>${esc(m.support_group || "—")}</td>
              <td>${esc(m.recommended_action)}</td>
              <td>${renderCrossBadges(m.sys_id, "duplicates") || '<span class="muted">—</span>'}</td>
              ${actBtn}
            </tr>`;
          })
          .join("");
        const isOpen = state.expandedDupGroups.has(g.group_id);
        return `
        <div class="dup-group ${isOpen ? "" : "collapsed"}" id="dup-grp-${esc(g.group_id)}">
          <div class="dup-group-head" role="button" tabindex="0" aria-expanded="${isOpen ? "true" : "false"}"
               data-action="toggle-dup-group" data-keydown-action="toggle-dup-group" data-group-id="${esc(g.group_id)}">
            <div>
              <span class="grp-chev">${isOpen ? "▾" : "▸"}</span>
              <strong>${esc(g.group_id)} — ${esc(g.canonical_app)}</strong>
              <span class="badge b-info">${esc(g.category)}</span>
              <span class="badge b-med">${esc(g.scope_type)}</span>
              <span class="badge b-ok">${g.member_count} CIs</span>
              ${g.csdm_anomaly ? '<span class="badge b-high">CSDM Anomaly</span>' : ""}
              <div class="dup-group-meta">${esc(g.rationale)}${g.csdm_anomaly_detail ? " | " + esc(g.csdm_anomaly_detail) : ""}</div>
            </div>
            <button type="button" class="btn-sm" data-action="copy-dup-teams" data-group-id="${esc(g.group_id)}">Copy for Teams</button>
          </div>
          <div class="dup-group-body">
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    ${LIVE.enabled ? `<th class="col-action col-sel"><input type="checkbox" class="dup-grp-sel" data-group="${esc(g.group_id)}" title="Select all members of this group" ${grpSelectable && grpSelected === grpSelectable ? "checked" : ""} ${grpSelectable ? "" : "disabled"} data-change-action="sel-group"></th>` : ""}
                    <th ${sortThAttrs("dupm", "ci")}>CI Name</th>
                    <th ${sortThAttrs("dupm", "cls")}>Class</th>
                    <th ${sortThAttrs("dupm", "status")}>Status</th>
                    <th ${sortThAttrs("dupm", "score", "desc")}>Score</th>
                    <th ${sortThAttrs("dupm", "sg")}>Support Group</th>
                    <th ${sortThAttrs("dupm", "action")}>Recommended Action</th>
                    <th ${sortThAttrs("dupm", "corr", "desc")}>Correlations</th>
                    ${LIVE.enabled ? '<th class="col-action">Action</th>' : ""}
                  </tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
              </table>
            </div>
          </div>
        </div>`;
      })
      .join("");
  }
  renderPagination("dup-pag", groups.length, state.dupPage, state.dupPageSize, "dup");
  updateSelUi("dup");
}

function toggleDupGroup(groupId) {
  if (state.expandedDupGroups.has(groupId)) state.expandedDupGroups.delete(groupId);
  else state.expandedDupGroups.add(groupId);
  renderDuplicatesTab();
}
function expandAllDupGroups() {
  for (const g of getFilteredDuplicateGroups()) state.expandedDupGroups.add(g.group_id);
  renderDuplicatesTab();
}
function collapseAllDupGroups() {
  state.expandedDupGroups.clear();
  renderDuplicatesTab();
}

function getFilteredDuplicateGroups(updateCounts = false) {
  const groups = (DATA.duplicates && DATA.duplicates.enriched_groups) || [];
  const q = (document.getElementById("dup-search").value || "").trim().toLowerCase();
  const multiOnly = document.getElementById("dup-multi-only").checked;
  const basePredicate = multiOnly || q
    ? (g) => {
        if (multiOnly && !g.members.some((m) => isMultiAnomalyCi(m.sys_id))) return false;
        if (q) {
          const hay = g._hay || `${g.group_id} ${g.canonical_app} ${g.rationale} ${g.members.map((m) => m.name + " " + m.support_group).join(" ")}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      }
    : null;
  return filterWithFacets(
    groups,
    basePredicate,
    [
      { id: "dup-cat", getValues: (g) => g.category, selected: getMultiSelectValues("dup-cat") },
      { id: "dup-scope", getValues: (g) => g.scope_type, selected: getMultiSelectValues("dup-scope") },
      { id: "dup-cls", getValues: (g) => g.classes_involved || [], selected: getMultiSelectValues("dup-cls") },
      { id: "dup-sg", getValues: (g) => g.members.map((m) => m.support_group || "(Unassigned)"), selected: getMultiSelectValues("dup-sg") },
    ],
    updateCounts
  );
}

function copyGroupForTeams(groupId) {
  const g = ((DATA.duplicates && DATA.duplicates.enriched_groups) || []).find((x) => x.group_id === groupId);
  if (!g) return;
  const lines = [
    `[${g.group_id}] ${g.canonical_app} (${g.category})`,
    `Recommended Master: ${g.recommended_master_name}`,
    ...g.members.map((m) => `- ${m.name} (${m.sys_class_name}, ${m.operational_status}, score ${m.master_score}) -> ${m.recommended_action}`),
  ];
  if (navigator.clipboard) navigator.clipboard.writeText(lines.join("\n"));
}

// =========================================================================
// TAB 4 RENDERING: UNUSED CIs
// =========================================================================
function renderUnusedTab() {
  if (!DATA.unused) return;
  const us = DATA.unused.stats || {};
  const vc = us.verdict_counts || {};
  const curVs = getMultiSelectValues("un-verdict");
  const verdicts = [
    "1 - Retire Recommended",
    "2 - Inactive Island to Review",
    "3 - Isolated but Used",
    "4 - Protected (Recent)",
    "5 - Useful / Active",
  ];
  document.getElementById("un-kpis").innerHTML = verdicts
    .map(
      (v) => `
    <div class="kpi-card clickable ${curVs.has(v) ? "active-filter" : ""}" data-action="toggle-unused-verdict" data-verdict="${esc(v)}">
      <div class="kpi-label">${esc(v)}</div>
      <div class="kpi-value">${vc[v] || 0}</div>
      <div class="kpi-sub">Click to filter (multi-select)</div>
    </div>`
    )
    .join("");
  renderUnusedTable();
  renderIslandsTab();
}

function toggleUnusedVerdict(v) {
  toggleMultiSelectValue("un-verdict", v);
  state.unPage = 1;
  switchUnusedSubtab("all");
  renderUnusedTab();
  syncUrlHash();
}

function getFilteredUnusedRows(updateCounts = false) {
  const rows = (DATA.unused && DATA.unused.rows) || [];
  const q = (document.getElementById("un-search").value || "").trim().toLowerCase();
  const cautionOnly = document.getElementById("un-caution-only").checked;
  const multiOnly = document.getElementById("un-multi-only").checked;
  const basePredicate = cautionOnly || multiOnly || q
    ? (r) => {
        if (cautionOnly && !r.caution_flags) return false;
        if (multiOnly && !isMultiAnomalyCi(r.sys_id)) return false;
        if (q) {
          const hay = r._hay || `${r.name} ${r.sys_id} ${r.sys_class_name} ${r.support_group} ${r.cluster_id} ${r.rationale}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      }
    : null;
  return filterWithFacets(
    rows,
    basePredicate,
    [
      { id: "un-verdict", getValues: (r) => r.verdict, selected: getMultiSelectValues("un-verdict") },
      { id: "un-fam", getValues: (r) => r.class_family, selected: getMultiSelectValues("un-fam") },
      { id: "un-cls", getValues: (r) => r.sys_class_name, selected: getMultiSelectValues("un-cls") },
      { id: "un-sg", getValues: (r) => r.support_group || "(Unassigned)", selected: getMultiSelectValues("un-sg") },
      { id: "un-prio", getValues: (r) => r.retirement_priority, selected: getMultiSelectValues("un-prio") },
    ],
    updateCounts
  );
}

function verdictBadge(v, score) {
  if (v.startsWith("1")) return `<span class="badge b-crit">${esc(v)}</span> <span class="badge b-crit">${score}</span>`;
  if (v.startsWith("2")) return `<span class="badge b-high">${esc(v)}</span> <span class="badge b-high">${score}</span>`;
  if (v.startsWith("3")) return `<span class="badge b-med">${esc(v)}</span>`;
  if (v.startsWith("4")) return `<span class="badge b-info">${esc(v)}</span>`;
  return `<span class="badge b-ok">${esc(v)}</span>`;
}

function renderUnusedTable() {
  const rows = sortRows("un", getFilteredUnusedRows(true));
  const slice = rows.slice((state.unPage - 1) * state.pageSize, state.unPage * state.pageSize);
  const tbody = document.getElementById("un-body");
  state.pageKeys.un = [];
  if (!slice.length) {
    tbody.innerHTML = '<tr><td colspan="10" class="empty-msg">No CIs found matching the current filters.</td></tr>';
  } else {
    tbody.innerHTML = slice
      .map((r) => {
        const selCell = LIVE.enabled
          ? selRowCell("un", r.sys_id, r.name, { module: "unused", ci_sys_id: r.sys_id })
          : "";
        const actBtn = LIVE.enabled
          ? `<td class="col-action"><button type="button" class="btn-sm btn-primary" data-action="open-unused-ci-modal" data-ci-id="${esc(r.sys_id)}">Resolve</button></td>`
          : "";
        const lastInfo = r.last_ticket_date
          ? `<div class="muted">Latest: ${esc(r.last_ticket_date)} ${esc(r.last_ticket_number)}</div>`
          : "";
        return `<tr>
          ${selCell}
          <td>${verdictBadge(r.verdict, r.retirement_score)}${r.cluster_id ? `<div class="mono muted">${esc(r.cluster_id)} (${r.cluster_size} CIs)</div>` : ""}</td>
          <td><strong>${ciLink(r.name, r.snow_url)}</strong><div class="muted">${esc(r.sys_class_name)} • ${esc(r.class_family)}</div></td>
          <td>${esc(r.operational_status)}<div class="muted">${esc(r.install_status)}</div></td>
          <td>Active: <strong>${r.active_rel_count}</strong><div class="muted">Retired: ${r.retired_rel_count}</div></td>
          <td><strong>${r.recent_ticket_count}</strong> (${r.open_ticket_count} open)${lastInfo}</td>
          <td>${esc(r.support_group || "—")}</td>
          <td><div>${esc(r.rationale)}</div>${r.caution_flags ? `<div class="badge b-med">${esc(r.caution_flags)}</div>` : ""}</td>
          <td>${renderCrossBadges(r.sys_id, "unused") || '<span class="muted">—</span>'}</td>
          ${actBtn}
        </tr>`;
      })
      .join("");
  }
  renderPagination("un-pag", rows.length, state.unPage, state.pageSize, "un");
  updateSelUi("un");
}

function renderIslandsTab() {
  const islands = (DATA.unused && DATA.unused.islands) || [];
  const el = document.getElementById("un-isl-body");
  if (!islands.length) {
    el.innerHTML = '<div class="empty-msg">No inactive islands detected.</div>';
    return;
  }
  el.innerHTML = islands
    .map((isl) => {
      const isOpen = state.expandedIslands.has(isl.cluster_id);
      const btn = LIVE.enabled
        ? `<button type="button" class="btn-sm btn-danger" data-action="open-unused-island-modal" data-cluster-id="${esc(isl.cluster_id)}">Retire entire island (${isl.size} CIs)</button>`
        : "";
      const mems = sortRows("isl", isl.members)
        .map((m) => `<tr>
          <td>${ciLink(m.name, m.snow_url)} ${renderRemediatedBadgeForCi(m.sys_id)}</td>
          <td>${esc(m.sys_class_name)}</td>
          <td>${esc(m.operational_status)}</td>
          <td><strong>${m.retirement_score}</strong></td>
        </tr>`)
        .join("");
      return `<div class="dup-group ${isOpen ? "" : "collapsed"}" id="isl-grp-${esc(isl.cluster_id)}">
        <div class="dup-group-head" role="button" tabindex="0" aria-expanded="${isOpen ? "true" : "false"}"
             data-action="toggle-island-group" data-keydown-action="toggle-island-group" data-cluster-id="${esc(isl.cluster_id)}">
          <div>
            <span class="grp-chev">${isOpen ? "▾" : "▸"}</span>
            <strong>${esc(isl.cluster_id)}</strong> — ${isl.size} linked CIs with zero tickets (max score ${isl.max_score})
            <div class="dup-group-meta">Classes: ${esc((isl.classes || []).join(", "))} • Support Groups: ${esc((isl.support_groups || []).join(", ") || "—")}</div>
          </div>
          ${btn}
        </div>
        <div class="dup-group-body">
          <div class="table-wrap"><table><thead><tr><th ${sortThAttrs("isl", "ci")}>CI</th><th ${sortThAttrs("isl", "cls")}>Class</th><th ${sortThAttrs("isl", "status")}>Status</th><th ${sortThAttrs("isl", "score", "desc")}>Score</th></tr></thead><tbody>${mems}</tbody></table></div>
        </div>
      </div>`;
    })
    .join("");
}

function toggleIslandGroup(clusterId) {
  if (state.expandedIslands.has(clusterId)) state.expandedIslands.delete(clusterId);
  else state.expandedIslands.add(clusterId);
  renderIslandsTab();
}
function expandAllIslands() {
  for (const isl of (DATA.unused && DATA.unused.islands) || []) state.expandedIslands.add(isl.cluster_id);
  renderIslandsTab();
}
function collapseAllIslands() {
  state.expandedIslands.clear();
  renderIslandsTab();
}

// =========================================================================
// FILTERED CSV EXPORTS
// =========================================================================
function exportMultiCsv() {
  const rows = sortRows("ov", getFilteredMultiAnomalies());
  downloadCsv("multi_anomaly_cis.csv", [
    "cross_priority_score", "axes_count", "axes_impacted", "combined_recommendation",
    "ci_sys_id", "ci_name", "sys_class_name", "operational_status", "support_group",
    "relations_summary", "duplicates_summary", "unused_summary", "snow_url"
  ], rows);
}

function exportLifecycleFilteredCsv() {
  downloadCsv("lifecycle_anomalies_filtered.csv", [
    "finding_id", "rule_id", "severity", "action_type", "ci_sys_id", "ci_name",
    "ci_class_label", "operational_status", "support_group", "related_active_count",
    "related_retired_count", "detail", "recommended_action", "snow_url"
  ], sortRows("lc", getFilteredLifecycle()));
}

function exportRelationsFilteredCsv() {
  downloadCsv("relation_anomalies_filtered.csv", [
    "finding_id", "rule_id", "severity", "parent_name", "parent_class_label",
    "child_name", "child_class_label", "actual_type", "expected_rule", "detail", "rel_snow_url"
  ], sortRows("rl", getFilteredRelations()));
}

function exportDuplicatesFilteredCsv() {
  const flat = [];
  for (const g of getFilteredDuplicateGroups()) {
    for (const m of sortRows("dupm", g.members)) {
      flat.push({
        group_id: g.group_id,
        canonical_app: g.canonical_app,
        category: g.category,
        scope_type: g.scope_type,
        sys_id: m.sys_id,
        name: m.name,
        sys_class_name: m.sys_class_name,
        operational_status: m.operational_status,
        master_score: m.master_score,
        is_recommended_master: m.is_recommended_master ? "Yes" : "No",
        support_group: m.support_group,
        recommended_action: m.recommended_action,
        snow_url: m.snow_url,
      });
    }
  }
  downloadCsv("duplicate_cis_filtered.csv", [
    "group_id", "canonical_app", "category", "scope_type", "sys_id", "name",
    "sys_class_name", "operational_status", "master_score", "is_recommended_master",
    "support_group", "recommended_action", "snow_url"
  ], flat);
}

function exportUnusedFilteredCsv() {
  downloadCsv("unused_cis_filtered.csv", [
    "verdict", "retirement_score", "retirement_priority", "cluster_id", "sys_id",
    "name", "class_family", "sys_class_name", "operational_status", "active_rel_count",
    "recent_ticket_count", "last_ticket_date", "support_group", "caution_flags", "rationale", "snow_url"
  ], sortRows("un", getFilteredUnusedRows()));
}

// =========================================================================
// INTERACTIVE REMEDIATION & ROLLBACK (--serve)
// =========================================================================
async function apiCall(method, path, body) {
  const headers = { "Accept": "application/json" };
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
    headers["X-CSRF-Token"] = LIVE.csrf_token;
  }
  const resp = await fetch(path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

function openRelModal(findingId) {
  startPreview({ module: "relations", finding_id: findingId });
}
function openDupMemberModal(groupId, sysId) {
  startPreview({ module: "duplicates", target_kind: "member", group_id: groupId, sys_id: sysId });
}
function openDupMissingModal(bsId, baId) {
  startPreview({ module: "duplicates", target_kind: "missing_relation", bs_sys_id: bsId, ba_sys_id: baId });
}
function openUnusedCiModal(ciId) {
  startPreview({ module: "unused", ci_sys_id: ciId });
}
function openUnusedIslandModal(clusterId) {
  startPreview({ module: "unused", cluster_id: clusterId, action_choice: "retire_island" });
}

async function startPreview(req, keepPickerFilters = false) {
  if (!keepPickerFilters) state.ciPickers = {};
  state.bulk = null;
  state.pendingReq = { ...req };
  document.getElementById("rem-modal-title").textContent = "Resolve Anomaly";
  openDialog("rem-modal");
  document.getElementById("rem-modal-body").innerHTML = '<div class="muted">Live ServiceNow pre-check...</div>';
  setRemConfirmButton("Execute", confirmRemModal, true);
  try {
    const plan = await apiCall("POST", "/api/preview", state.pendingReq);
    renderPlanModal(plan);
  } catch (err) {
    document.getElementById("rem-modal-body").innerHTML = `<div class="warn-box">Error: ${esc(err.message)}</div>`;
  }
}

function renderPlanModal(plan) {
  state.lastPlan = plan;
  const body = document.getElementById("rem-modal-body");
  const confirmBtn = document.getElementById("rem-confirm-btn");
  const modeNote = plan.dry_run
    ? '<span class="badge b-rem-dry">SIMULATION MODE (dry-run)</span>'
    : '<span class="badge b-rem-live">LIVE SERVICENOW WRITE</span>';

  let controlsHtml = "";
  const avail = plan.available_actions || [];
  if (avail.length > 1 || (avail.length === 1 && avail[0].id !== plan.action_choice)) {
    const opts = avail
      .map((a) => `<option value="${esc(a.id)}" ${a.id === plan.action_choice ? "selected" : ""}>${esc(a.label)}</option>`)
      .join("");
    controlsHtml += `<div class="form-row"><label>Action</label><select id="mod-action" data-change-action="modal-field">${opts}</select></div>`;
  }

  // Action-specific form fields
  if (plan.module === "relations" && (plan.action_choice === "attach_parent" || plan.action_choice === "set_load_balancer")) {
    const targetCls = plan.target_classes || [];
    const relCandMap = (LIVE.candidates && LIVE.candidates.relations) || {};
    const options = [];
    for (const tc of targetCls) {
      for (const c of relCandMap[tc] || []) options.push(c);
    }
    const selVal = state.pendingReq.target_ci_sys_id || plan.suggested_target_id || "";
    const fieldLbl = plan.action_choice === "set_load_balancer"
      ? `Load Balancer CI (${targetCls.join(", ")})`
      : `Target CI (${targetCls.join(", ")})`;
    const suggestedCands = plan.suggested_candidates || [];
    const seenIds = new Set();
    const pickerItems = [];
    for (const sc of suggestedCands) {
      if (!sc || !sc.sys_id || seenIds.has(sc.sys_id)) continue;
      seenIds.add(sc.sys_id);
      const tag = sc.is_clear_winner ? "★ Suggested" : "★ Candidate";
      const via = (sc.via_pools || []).length ? ` via ${sc.via_pools.join(", ")}` : "";
      const proof = `${sc.resource_count}/${sc.total_resources} resource(s)${via}`;
      pickerItems.push({ value: sc.sys_id, name: sc.name, text: `${tag}: ${sc.name} (${sc.label}) — ${proof}` });
    }
    for (const c of options) {
      if (seenIds.has(c.sys_id)) continue;
      seenIds.add(c.sys_id);
      pickerItems.push({ value: c.sys_id, name: c.name, text: `${c.name} (${c.label})` });
    }
    if (plan.suggestion_reason) {
      controlsHtml += `<div class="muted" style="margin-bottom:6px">${esc(plan.suggestion_reason)}</div>`;
    }
    controlsHtml += ciPickerHtml("mod-target-ci", fieldLbl, pickerItems, selVal);
    if (plan.rule_id === "STR-DI-NO-BA") {
      const dir = state.pendingReq.di_direction || "ba_parent";
      controlsHtml += `<div class="form-row"><label>Data Interface Direction</label>
        <select id="mod-di-dir" data-change-action="modal-field">
          <option value="ba_parent" ${dir === "ba_parent" ? "selected" : ""}>Business Application (Parent) → Data Interface (Child)</option>
          <option value="di_parent" ${dir === "di_parent" ? "selected" : ""}>Data Interface (Parent) → Business Application (Child)</option>
        </select></div>`;
    }
  }

  if (plan.module === "relations" && plan.action_choice === "set_support_group") {
    controlsHtml += sgPickerHtml("mod-sg", "Assignable Support Group", state.pendingReq.support_group_sys_id || "", "modal-field", () => {
      if (state.lastPlan === plan && !state.bulk) renderPlanModal(plan);
    });
  }

  if (plan.module === "relations" && (plan.expected_type_names || []).length > 1) {
    const curT = state.pendingReq.selected_type_name || plan.expected_type_names[0];
    controlsHtml += `<div class="form-row"><label>Expected Relationship Type</label>
      <select id="mod-rel-type" data-change-action="modal-field">
        ${plan.expected_type_names.map((t) => `<option value="${esc(t)}" ${t === curT ? "selected" : ""}>${esc(t)}</option>`).join("")}
      </select></div>`;
  }

  if (plan.module === "duplicates" && ["rename_bs", "rename_ci", "promote_create_ba"].includes(plan.action_choice)) {
    const curName = state.pendingReq.new_name != null ? state.pendingReq.new_name : (plan.suggested_name || "");
    controlsHtml += `<div class="form-row"><label>New Name</label>
      <input type="text" id="mod-new-name" value="${esc(curName)}" data-change-action="modal-field"></div>`;
    if (plan.action_choice === "rename_bs") {
      const chk = state.pendingReq.link_to_master ? "checked" : "";
      controlsHtml += `<div class="form-row"><label><input type="checkbox" id="mod-link-master" ${chk} data-change-action="modal-field"> Also create Instantiates relationship to master BA</label></div>`;
    }
  }

  if (plan.module === "unused" && plan.action_choice === "attach_ci") {
    const allCands = (LIVE.candidates && LIVE.candidates.unused) || [];
    const selTarget = state.pendingReq.target_ci_sys_id || plan.suggested_target_id || "";
    const curType = state.pendingReq.rel_type_name || plan.suggested_rel_type || "Depends on::Used by";
    const curDir = state.pendingReq.direction || plan.suggested_direction || "target_parent";
    const typeList = plan.rel_type_names || [curType];
    controlsHtml += ciPickerHtml(
      "mod-target-ci",
      "Active Target CI",
      allCands.slice(0, 1500).map((c) => ({ value: c.sys_id, name: c.name, text: `${c.name} (${c.sys_class_name})` })),
      selTarget,
    );
    controlsHtml += `<div class="form-row"><label>Relationship Type</label>
      <select id="mod-unused-reltype" data-change-action="modal-field">
        ${typeList.map((t) => `<option value="${esc(t)}" ${t === curType ? "selected" : ""}>${esc(t)}</option>`).join("")}
      </select></div>
      <div class="form-row"><label>Relationship Direction</label>
      <select id="mod-unused-dir" data-change-action="modal-field">
        <option value="target_parent" ${curDir === "target_parent" ? "selected" : ""}>Target CI (Parent) → This CI (Child)</option>
        <option value="ci_parent" ${curDir === "ci_parent" ? "selected" : ""}>This CI (Parent) → Target CI (Child)</option>
      </select></div>`;
  }

  const warns = (plan.warnings || []).map((w) => `<div class="warn-box">${esc(w)}</div>`).join("");
  const opsJson = plan.operations && plan.operations.length
    ? `<div class="form-row"><label>Planned ServiceNow Operations (${plan.operations.length})</label><div class="pre-box">${esc(JSON.stringify(plan.operations, null, 2))}</div></div>`
    : "";

  body.innerHTML = `
    <div style="margin-bottom:10px">${modeNote} <span class="badge b-info">${esc(plan.module)}</span></div>
    <p><strong>${esc(plan.summary)}</strong></p>
    ${controlsHtml}
    ${warns}
    ${opsJson}
  `;

  confirmBtn.disabled = Boolean(plan.blocked || !plan.operations || !plan.operations.length);
  confirmBtn.textContent = plan.dry_run ? "Simulate (dry-run)" : "Confirm ServiceNow Write";
}

function onModalFieldChange() {
  const req = { ...state.pendingReq };
  const elAct = document.getElementById("mod-action");
  if (elAct) req.action_choice = elAct.value;
  const elTgt = document.getElementById("mod-target-ci");
  if (elTgt) req.target_ci_sys_id = elTgt.value;
  const elDi = document.getElementById("mod-di-dir");
  if (elDi) req.di_direction = elDi.value;
  const elRt = document.getElementById("mod-rel-type");
  if (elRt) req.selected_type_name = elRt.value;
  const elNm = document.getElementById("mod-new-name");
  if (elNm) req.new_name = elNm.value;
  const elLm = document.getElementById("mod-link-master");
  if (elLm) req.link_to_master = elLm.checked;
  const elUrt = document.getElementById("mod-unused-reltype");
  if (elUrt) req.rel_type_name = elUrt.value;
  const elUd = document.getElementById("mod-unused-dir");
  if (elUd) req.direction = elUd.value;
  const elSg = document.getElementById("mod-sg");
  if (elSg) req.support_group_sys_id = elSg.value;
  startPreview(req, true);
}

function normSearch(v) {
  return String(v == null ? "" : v).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

// Filterable CI list: typing filters client-side (no preview round-trip); the filter text survives modal re-renders.
function ciPickerHtml(id, label, items, selVal, changeAction = "modal-field", unit = "CI", recompute = false) {
  const prev = state.ciPickers[id];
  const query = prev ? prev.query : "";
  state.ciPickers[id] = { items, query, selVal, unit };
  const recAttr = changeAction === "bulk-field" ? ` data-recompute="${recompute ? "1" : "0"}"` : "";
  return `<div class="form-row"><label>${esc(label)}</label>
    <input type="text" class="ci-picker-search" id="${esc(id)}-filter" placeholder="Filter by name..." value="${esc(query)}" data-input-action="ci-picker-filter" data-picker-id="${esc(id)}" autocomplete="off">
    <select id="${esc(id)}" size="8" class="ci-picker-list" data-change-action="${esc(changeAction)}"${recAttr}>${ciPickerOptions(id)}</select>
    <div class="muted ci-picker-count" id="${esc(id)}-count">${esc(ciPickerCountText(id))}</div></div>`;
}

function ciPickerMatches(id) {
  const p = state.ciPickers[id];
  const tokens = normSearch(p.query).split(/\s+/).filter(Boolean);
  if (!tokens.length) return p.items;
  return p.items.filter((it) => {
    const n = normSearch(it.name);
    return tokens.every((t) => n.includes(t));
  });
}

function ciPickerOptions(id) {
  const p = state.ciPickers[id];
  const matches = ciPickerMatches(id);
  const list = p.selVal && !matches.some((it) => it.value === p.selVal)
    ? [...p.items.filter((it) => it.value === p.selVal), ...matches]
    : matches;
  return list
    .map((it) => `<option value="${esc(it.value)}" ${it.value === p.selVal ? "selected" : ""}>${esc(it.text)}</option>`)
    .join("");
}

function ciPickerCountText(id) {
  const p = state.ciPickers[id];
  const n = ciPickerMatches(id).filter((it) => it.value).length;
  const total = p.items.filter((it) => it.value).length;
  const unit = p.unit || "CI";
  return p.query.trim() ? `${n} / ${total} ${unit}` : `${total} ${unit}`;
}

function filterCiPicker(id, query) {
  const p = state.ciPickers[id];
  if (!p) return;
  p.query = query;
  document.getElementById(id).innerHTML = ciPickerOptions(id);
  document.getElementById(`${id}-count`).textContent = ciPickerCountText(id);
}

// Assignable support groups are fetched once from the live server and reused by single and bulk modals.
function loadAssignableGroups() {
  if (state.sgGroups) return Promise.resolve(state.sgGroups);
  if (!state.sgGroupsLoading) {
    state.sgGroupsLoading = apiCall("POST", "/api/support-groups", {})
      .then((data) => { state.sgGroups = data; return data; })
      .catch((err) => { state.sgGroups = { groups: [], warnings: [], error: err.message }; return state.sgGroups; })
      .finally(() => { state.sgGroupsLoading = null; });
  }
  return state.sgGroupsLoading;
}

function retryAssignableGroups() {
  state.sgGroups = null;
  const rerender = state.sgRetry;
  state.sgRetry = null;
  if (typeof rerender === "function") rerender();
}

function sgPickerHtml(id, label, selVal, changeAction, rerender, extraItems = []) {
  const data = state.sgGroups;
  if (!data) {
    loadAssignableGroups().then(rerender);
    return `<div class="form-row"><label>${esc(label)}</label><div class="muted">Loading assignable groups from ServiceNow...</div></div>`;
  }
  if (data.error) {
    state.sgRetry = rerender;
    return `<div class="form-row"><label>${esc(label)}</label><div class="warn-box">Unable to load assignable groups: ${esc(data.error)}
      <div style="margin-top:6px"><button type="button" class="btn-sm" data-action="retry-sg">Retry</button></div></div></div>`;
  }
  const items = (data.groups || []).map((g) => {
    const members = g.active_members == null ? "" : ` • ${g.active_members} active member(s)`;
    return { value: g.sys_id, name: g.name, text: `${g.name} (${(g.types || []).join(", ")}${members})` };
  });
  const crit = `Active groups of type ${(data.allowed_types || ["itsm"]).join(" | ")} with at least one active member`;
  const warns = (data.warnings || []).map((w) => `<div class="warn-box">${esc(w)}</div>`).join("");
  return `${ciPickerHtml(id, label, [...extraItems, ...items], selVal, changeAction, "groups", false)}
    <div class="muted ci-picker-count" style="margin-top:-6px;margin-bottom:8px">${esc(crit)}</div>${warns}`;
}

async function confirmRemModal() {
  const btn = document.getElementById("rem-confirm-btn");
  btn.disabled = true;
  try {
    const res = await apiCall("POST", "/api/remediate", state.pendingReq);
    applyRemediationResultToState(res);
    renderAllTabs();
    const rbBtn = res.rollback_available
      ? `<button type="button" class="btn-sm btn-danger" data-action="rollback-id" data-rem-id="${esc(res.remediation_id)}">Undo (Rollback)</button>`
      : "";
    document.getElementById("rem-modal-body").innerHTML = `
      <div class="badge ${res.dry_run ? "b-rem-dry" : "b-rem-live"}">${res.dry_run ? "Simulation recorded" : "Write executed"} (${esc(res.remediation_id)})</div>
      <p><strong>${esc(res.summary)}</strong></p>
      ${rbBtn}
      <div class="pre-box" style="margin-top:10px">${esc(JSON.stringify(res.operations, null, 2))}</div>
    `;
  } catch (err) {
    document.getElementById("rem-modal-body").innerHTML = `<div class="warn-box">Error: ${esc(err.message)}</div>`;
  }
  // Once the action has run, the primary button (same position) closes the modal.
  setRemConfirmButton("Close", closeRemModal, false);
}

function setRemConfirmButton(label, handler, disabled) {
  const btn = document.getElementById("rem-confirm-btn");
  btn.textContent = label;
  state.remConfirmHandler = handler || null;
  btn.disabled = Boolean(disabled);
}

// =========================================================================
// ROW SELECTION & BULK REMEDIATION
// =========================================================================
const SEL_RENDERERS = {
  lc: () => renderLifecycleTable(),
  rl: () => renderRelationsTable(),
  un: () => renderUnusedTable(),
  dup: () => renderDuplicatesTab(),
};

function selRowCell(kind, key, label, req, group = "") {
  state.pageKeys[kind].push({ key, label, req, group });
  const checked = state.sel[kind].has(key) ? "checked" : "";
  return `<td class="col-action col-sel"><input type="checkbox" aria-label="Select row" data-kind="${esc(kind)}" data-key="${esc(key)}" ${checked} data-change-action="sel-row"></td>`;
}

function toggleSel(kind, key, checked) {
  const entry = state.pageKeys[kind].find((e) => e.key === key);
  if (checked && entry) state.sel[kind].set(key, entry);
  else state.sel[kind].delete(key);
  if (kind === "dup") {
    document.querySelectorAll(".dup-grp-sel").forEach((el) => {
      const keys = state.pageKeys.dup.filter((e) => e.group === el.dataset.group);
      el.checked = keys.length > 0 && keys.every((e) => state.sel.dup.has(e.key));
    });
  }
  updateSelUi(kind);
}

function toggleSelPage(kind, checked) {
  for (const e of state.pageKeys[kind]) {
    if (checked) state.sel[kind].set(e.key, e);
    else state.sel[kind].delete(e.key);
  }
  SEL_RENDERERS[kind]();
}

function toggleSelGroup(group, checked) {
  for (const e of state.pageKeys.dup.filter((x) => x.group === group)) {
    if (checked) state.sel.dup.set(e.key, e);
    else state.sel.dup.delete(e.key);
  }
  renderDuplicatesTab();
}

function clearSel(kind) {
  state.sel[kind].clear();
  SEL_RENDERERS[kind]();
}

function updateSelUi(kind) {
  if (!LIVE.enabled) return;
  const n = state.sel[kind].size;
  const head = document.getElementById(`${kind}-sel-page`);
  if (head) {
    const keys = state.pageKeys[kind];
    const onPage = keys.filter((e) => state.sel[kind].has(e.key)).length;
    head.checked = keys.length > 0 && onPage === keys.length;
    head.indeterminate = onPage > 0 && onPage < keys.length;
    head.disabled = keys.length === 0;
  }
  const bar = document.getElementById(`${kind}-bulk`);
  if (!bar) return;
  if (!n) {
    bar.style.display = "none";
    bar.innerHTML = "";
    return;
  }
  bar.style.display = "";
  bar.innerHTML = `<strong>${n} row(s) selected</strong>
    <button type="button" class="btn-sm btn-primary" data-action="open-bulk" data-kind="${esc(kind)}">Resolve selected (${n})</button>
    <button type="button" class="btn-sm" data-action="clear-sel" data-kind="${esc(kind)}">Clear selection</button>`;
}

async function runPool(items, worker, concurrency = 4) {
  let idx = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const it = items[idx++];
      await worker(it);
    }
  });
  await Promise.all(runners);
}

function bulkReqFor(item) {
  const b = state.bulk;
  const req = { ...item.req };
  if (b.action && (!item.actionIds || item.actionIds.includes(b.action))) req.action_choice = b.action;
  const p = b.params;
  const plan = item.plan || {};
  if (p.target_ci_sys_id) req.target_ci_sys_id = p.target_ci_sys_id;
  if (p.di_direction && plan.rule_id === "STR-DI-NO-BA") req.di_direction = p.di_direction;
  if (p.selected_type_name && (plan.expected_type_names || []).includes(p.selected_type_name)) {
    req.selected_type_name = p.selected_type_name;
  }
  if (p.link_to_master) req.link_to_master = true;
  if (p.rel_type_name) req.rel_type_name = p.rel_type_name;
  if (p.direction) req.direction = p.direction;
  if (p.support_group_sys_id) req.support_group_sys_id = p.support_group_sys_id;
  return req;
}

function planIsExecutable(plan) {
  return Boolean(plan && !plan.blocked && plan.operations && plan.operations.length);
}

async function bulkPreview(onlyMismatched = false) {
  const b = state.bulk;
  const gen = ++b.gen;
  b.busy = true;
  renderBulkModal();
  const targets = onlyMismatched ? b.items.filter((it) => !it.plan || it.plan.action_choice !== b.action) : b.items;
  await runPool(targets, async (it) => {
    try {
      const plan = await apiCall("POST", "/api/preview", bulkReqFor(it));
      if (gen === b.gen) { it.plan = plan; it.error = null; }
    } catch (err) {
      if (gen === b.gen) { it.plan = null; it.error = err.message; }
    }
  });
  if (gen !== b.gen || state.bulk !== b) return;
  if (b.action && (b.action === "attach_parent" || b.action === "set_load_balancer") && b.params.target_ci_sys_id === undefined) {
    const plans = b.items.map((it) => it.plan).filter((p) => p && p.action_choice === b.action);
    let classes = null;
    for (const p of plans) {
      const tc = p.target_classes || [];
      classes = classes === null ? tc.slice() : classes.filter((c) => tc.includes(c));
    }
    const { commonWinnerId } = bulkSuggestedCandidates(plans);
    if (commonWinnerId && (classes || []).length) {
      const relCandMap = (LIVE.candidates && LIVE.candidates.relations) || {};
      const validIds = new Set();
      for (const tc of classes) {
        for (const c of relCandMap[tc] || []) validIds.add(c.sys_id);
      }
      if (validIds.has(commonWinnerId)) {
        b.params.target_ci_sys_id = commonWinnerId;
        if (plans.some((p) => p.needs_input)) {
          return bulkPreview(false);
        }
      }
    }
  }
  b.busy = false;
  renderBulkModal();
}

async function openBulkModal(kind) {
  const entries = [...state.sel[kind].values()];
  if (!entries.length) return;
  state.ciPickers = {};
  state.pendingReq = null;
  state.bulk = {
    kind,
    items: entries.map((e) => ({ key: e.key, label: e.label, req: e.req, plan: null, error: null, result: null })),
    action: "",
    commonActions: null,
    params: {},
    phase: "preview",
    busy: true,
    gen: 0,
  };
  document.getElementById("rem-modal-title").textContent = `Resolve ${entries.length} selected anomalies`;
  openDialog("rem-modal");
  setRemConfirmButton("Execute", confirmBulk, true);
  await bulkPreview();
  const b = state.bulk;
  if (!b || b.kind !== kind) return;
  for (const it of b.items) it.actionIds = it.plan ? (it.plan.available_actions || []).map((a) => a.id) : null;
  // Common actions = actions offered for every row that has at least one action
  const withActions = b.items.filter((it) => it.plan && (it.plan.available_actions || []).length);
  let common = withActions.length ? withActions[0].plan.available_actions.slice() : [];
  for (const it of withActions.slice(1)) {
    const ids = new Set(it.plan.available_actions.map((a) => a.id));
    common = common.filter((a) => ids.has(a.id));
  }
  b.commonActions = common;
  const defaults = new Set(withActions.map((it) => it.plan.action_choice));
  b.action = common.length ? (defaults.size === 1 && common.some((a) => defaults.has(a.id)) ? [...defaults][0] : common[0].id) : "";
  if (b.action) await bulkPreview(true);
  else renderBulkModal();
}

function bulkSuggestedCandidates(plans) {
  const validPlans = (plans || []).filter(Boolean);
  const commonWinnerId = validPlans.length > 0 && validPlans.every(
    (p) => p.suggested_target_id && p.suggested_target_id === validPlans[0].suggested_target_id
  )
    ? validPlans[0].suggested_target_id
    : "";

  const relCandMap = (LIVE.candidates && LIVE.candidates.relations) || {};
  const lookupById = new Map();
  for (const list of Object.values(relCandMap)) {
    for (const c of list || []) {
      if (c && c.sys_id && !lookupById.has(c.sys_id)) lookupById.set(c.sys_id, c);
    }
  }

  const candMap = new Map();
  const ensure = (id, name, label) => {
    if (!candMap.has(id)) {
      const fb = lookupById.get(id) || {};
      candMap.set(id, {
        sys_id: id,
        name: name || fb.name || id,
        label: label || fb.label || "",
        winnerRows: 0,
        candidateRows: 0,
      });
    }
    return candMap.get(id);
  };

  for (const p of validPlans) {
    const seen = new Set();
    for (const sc of p.suggested_candidates || []) {
      if (!sc || !sc.sys_id || seen.has(sc.sys_id)) continue;
      seen.add(sc.sys_id);
      const entry = ensure(sc.sys_id, sc.name, sc.label);
      entry.candidateRows += 1;
      if (p.suggested_target_id && p.suggested_target_id === sc.sys_id) {
        entry.winnerRows += 1;
      }
    }
    if (p.suggested_target_id && !seen.has(p.suggested_target_id)) {
      const entry = ensure(p.suggested_target_id, "", "");
      entry.candidateRows += 1;
      entry.winnerRows += 1;
    }
  }

  const ranked = Array.from(candMap.values()).sort(
    (a, b) => (b.winnerRows - a.winnerRows) || (b.candidateRows - a.candidateRows) || a.name.localeCompare(b.name, "en")
  );
  return { commonWinnerId, ranked };
}

function bulkSharedControlsHtml() {
  const b = state.bulk;
  const plans = b.items.map((it) => it.plan).filter((p) => p && (!b.action || p.action_choice === b.action));
  const module = plans.length ? plans[0].module : "";
  let html = "";
  if ((b.commonActions || []).length) {
    const opts = b.commonActions
      .map((a) => `<option value="${esc(a.id)}" ${a.id === b.action ? "selected" : ""}>${esc(a.label)}</option>`)
      .join("");
    html += `<div class="form-row"><label>Action applied to all selected rows</label><select id="bulk-action" data-change-action="bulk-field" data-recompute="1">${opts}</select></div>`;
  }
  const perRow = { value: "", name: "", text: "— Per-row suggestion (default) —" };

  if (module === "relations" && (b.action === "attach_parent" || b.action === "set_load_balancer")) {
    let classes = null;
    for (const p of plans) {
      const tc = p.target_classes || [];
      classes = classes === null ? tc.slice() : classes.filter((c) => tc.includes(c));
    }
    classes = classes || [];
    if (classes.length) {
      const relCandMap = (LIVE.candidates && LIVE.candidates.relations) || {};
      const opts = [];
      for (const tc of classes) for (const c of relCandMap[tc] || []) opts.push({ value: c.sys_id, name: c.name, text: `${c.name} (${c.label})` });
      const { commonWinnerId, ranked } = bulkSuggestedCandidates(plans);
      const validIds = new Set(opts.map((o) => o.value));
      const seenIds = new Set();
      const pinned = [];
      for (const sc of ranked) {
        if (!validIds.has(sc.sys_id) || seenIds.has(sc.sys_id)) continue;
        seenIds.add(sc.sys_id);
        const clsPart = sc.label ? ` (${sc.label})` : "";
        let text;
        if (sc.sys_id === commonWinnerId) {
          text = `★ Suggested (all ${plans.length} rows): ${sc.name}${clsPart}`;
        } else if (sc.winnerRows > 0) {
          text = `★ Suggested (${sc.winnerRows}/${plans.length} rows): ${sc.name}${clsPart}`;
        } else {
          text = `★ Candidate (${sc.candidateRows}/${plans.length} rows): ${sc.name}${clsPart}`;
        }
        pinned.push({ value: sc.sys_id, name: sc.name, text });
      }
      const remainingOpts = opts.filter((o) => !seenIds.has(o.value));
      if (commonWinnerId && validIds.has(commonWinnerId)) {
        const commonItem = ranked.find((sc) => sc.sys_id === commonWinnerId);
        const commonName = commonItem ? commonItem.name : commonWinnerId;
        html += `<div class="muted" style="margin-bottom:6px">Common suggested target for all ${plans.length} selected rows: <strong>${esc(commonName)}</strong></div>`;
      }
      const lbl = b.action === "set_load_balancer" ? `Load Balancer CI for all rows (${classes.join(", ")})` : `Target CI for all rows (${classes.join(", ")})`;
      html += ciPickerHtml("bulk-target-ci", lbl, [perRow, ...pinned, ...remainingOpts], b.params.target_ci_sys_id || "", "bulk-field", "CI", false);
    } else {
      html += '<div class="muted">The selected rows have no common target class: each row uses its own suggested target.</div>';
    }
    if (plans.some((p) => p.rule_id === "STR-DI-NO-BA")) {
      const d = b.params.di_direction || "";
      html += `<div class="form-row"><label>Data Interface Direction (STR-DI-NO-BA rows)</label>
        <select id="bulk-di-dir" data-change-action="bulk-field" data-recompute="0">
          <option value="" ${d === "" ? "selected" : ""}>— Per-row default —</option>
          <option value="ba_parent" ${d === "ba_parent" ? "selected" : ""}>Business Application (Parent) → Data Interface (Child)</option>
          <option value="di_parent" ${d === "di_parent" ? "selected" : ""}>Data Interface (Parent) → Business Application (Child)</option>
        </select></div>`;
    }
  }

  if (module === "relations" && b.action === "set_support_group") {
    const none = { value: "", name: "", text: "— Select a group —" };
    html += sgPickerHtml("bulk-sg", "Assignable Support Group for all rows", b.params.support_group_sys_id || "", "bulk-field", () => {
      if (state.bulk === b) renderBulkModal();
    }, [none]);
  }

  if (module === "relations") {
    const typeLists = plans.map((p) => (p.expected_type_names || []).join("|"));
    if (typeLists.length && typeLists.every((t) => t === typeLists[0]) && (plans[0].expected_type_names || []).length > 1) {
      const cur = b.params.selected_type_name || "";
      html += `<div class="form-row"><label>Expected Relationship Type</label>
        <select id="bulk-rel-type" data-change-action="bulk-field" data-recompute="0">
          <option value="" ${cur === "" ? "selected" : ""}>— Per-row default —</option>
          ${plans[0].expected_type_names.map((t) => `<option value="${esc(t)}" ${t === cur ? "selected" : ""}>${esc(t)}</option>`).join("")}
        </select></div>`;
    }
  }

  if (module === "duplicates" && ["rename_bs", "rename_ci", "promote_create_ba"].includes(b.action)) {
    html += '<div class="muted">Each row keeps its own suggested name.</div>';
    if (b.action === "rename_bs") {
      html += `<div class="form-row"><label><input type="checkbox" id="bulk-link-master" ${b.params.link_to_master ? "checked" : ""} data-change-action="bulk-field" data-recompute="0"> Also create Instantiates relationship to master BA</label></div>`;
    }
  }

  if (module === "unused" && b.action === "attach_ci") {
    const allCands = (LIVE.candidates && LIVE.candidates.unused) || [];
    html += ciPickerHtml(
      "bulk-target-ci",
      "Active Target CI for all rows",
      [perRow, ...allCands.slice(0, 1500).map((c) => ({ value: c.sys_id, name: c.name, text: `${c.name} (${c.sys_class_name})` }))],
      b.params.target_ci_sys_id || "",
      "bulk-field",
      "CI",
      false,
    );
    const typeList = (plans.find((p) => (p.rel_type_names || []).length) || {}).rel_type_names || [];
    const curT = b.params.rel_type_name || "";
    const curD = b.params.direction || "";
    html += `<div class="form-row"><label>Relationship Type</label>
      <select id="bulk-unused-reltype" data-change-action="bulk-field" data-recompute="0">
        <option value="" ${curT === "" ? "selected" : ""}>— Per-row suggestion —</option>
        ${typeList.map((t) => `<option value="${esc(t)}" ${t === curT ? "selected" : ""}>${esc(t)}</option>`).join("")}
      </select></div>
      <div class="form-row"><label>Relationship Direction</label>
      <select id="bulk-unused-dir" data-change-action="bulk-field" data-recompute="0">
        <option value="" ${curD === "" ? "selected" : ""}>— Per-row suggestion —</option>
        <option value="target_parent" ${curD === "target_parent" ? "selected" : ""}>Target CI (Parent) → This CI (Child)</option>
        <option value="ci_parent" ${curD === "ci_parent" ? "selected" : ""}>This CI (Parent) → Target CI (Child)</option>
      </select></div>`;
  }
  return html;
}

function bulkRowStatusHtml(it) {
  if (it.result) {
    if (it.result.error) return `<span class="bulk-ko">Failed</span><div class="muted">${esc(it.result.error)}</div>`;
    return `<span class="bulk-ok">${it.result.dry_run ? "Simulated" : "Done"}</span> <span class="mono muted">${esc(it.result.remediation_id || "")}</span>${it.result.rolled_back ? ' <span class="badge b-info">Rolled back</span>' : ""}`;
  }
  if (it.error) return `<span class="bulk-ko">Error</span><div class="muted">${esc(it.error)}</div>`;
  if (!it.plan) return '<span class="muted">Checking...</span>';
  if (it.plan.blocked) return `<span class="bulk-ko">Blocked</span><div class="muted">${esc(it.plan.summary || "")}</div>`;
  if (it.plan.action_choice !== state.bulk.action && state.bulk.action) return '<span class="bulk-ko">Action not applicable</span>';
  if (it.plan.needs_input) return `<span class="muted">Waiting for input</span><div class="muted">${esc(it.plan.suggestion_reason || it.plan.summary || "")}</div>`;
  if (!planIsExecutable(it.plan)) return `<span class="bulk-ko">Blocked</span><div class="muted">${esc(it.plan.summary || "")}</div>`;
  const warnHint = (it.plan.warnings || []).length ? `<div class="muted" style="color:var(--warn-inline)">${esc(it.plan.warnings[0])}</div>` : "";
  return `<span class="bulk-ok">Ready</span> (${it.plan.operations.length} op.)<div class="muted">${esc(it.plan.summary || "")}</div>${warnHint}`;
}

function bulkReadyItems() {
  const b = state.bulk;
  return b.items.filter((it) => planIsExecutable(it.plan) && (!b.action || it.plan.action_choice === b.action));
}

function renderBulkModal() {
  const b = state.bulk;
  if (!b) return;
  const body = document.getElementById("rem-modal-body");
  const anyPlan = b.items.find((it) => it.plan);
  const dry = anyPlan ? anyPlan.plan.dry_run : true;
  const modeNote = dry
    ? '<span class="badge b-rem-dry">SIMULATION MODE (dry-run)</span>'
    : '<span class="badge b-rem-live">LIVE SERVICENOW WRITE</span>';
  const ready = b.phase === "preview" ? bulkReadyItems() : [];
  let header = "";
  if (b.phase === "preview") {
    const noCommon = !b.busy && Array.isArray(b.commonActions) && !b.commonActions.length;
    header = `${noCommon ? '<div class="warn-box">No remediation action is shared by all selected rows. Narrow the selection (e.g. filter by rule) and try again.</div>' : bulkSharedControlsHtml()}
      <p><strong>${b.busy ? "Live ServiceNow pre-check..." : `${ready.length} / ${b.items.length} row(s) ready`}</strong></p>`;
  } else if (b.phase === "running") {
    const done = b.items.filter((it) => it.result).length;
    header = `<p><strong>Executing... ${done} / ${b.runCount}</strong></p>`;
  } else {
    const ok = b.items.filter((it) => it.result && !it.result.error).length;
    const ko = b.items.filter((it) => it.result && it.result.error).length;
    const canUndo = b.items.some((it) => it.result && it.result.rollback_available && !it.result.rolled_back);
    header = `<p><strong>${ok} row(s) ${dry ? "simulated" : "remediated"}, ${ko} failure(s).</strong></p>
      ${canUndo ? '<button type="button" class="btn-sm btn-danger" data-action="rollback-bulk">Undo whole batch (Rollback)</button>' : ""}`;
  }
  const rows = b.items
    .map((it) => `<tr><td>${esc(it.label)}<div class="mono muted">${esc((it.plan && it.plan.rule_id) || "")}</div></td><td>${bulkRowStatusHtml(it)}</td></tr>`)
    .join("");
  body.innerHTML = `
    <div style="margin-bottom:10px">${modeNote} <span class="badge b-info">bulk • ${b.items.length} row(s)</span></div>
    ${header}
    <table class="bulk-table"><thead><tr><th>Row</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>`;
  if (b.phase === "preview") {
    setRemConfirmButton(
      dry ? `Simulate ${ready.length} row(s) (dry-run)` : `Execute ${ready.length} ServiceNow write(s)`,
      confirmBulk,
      b.busy || !ready.length,
    );
  }
}

function onBulkFieldChange(actionChanged) {
  const b = state.bulk;
  if (!b || b.phase !== "preview") return;
  if (actionChanged) {
    const el = document.getElementById("bulk-action");
    b.action = el ? el.value : b.action;
    b.params = {};
    state.ciPickers = {};
  } else {
    const val = (id) => { const el = document.getElementById(id); return el ? el.value : ""; };
    b.params = {
      target_ci_sys_id: val("bulk-target-ci"),
      di_direction: val("bulk-di-dir"),
      selected_type_name: val("bulk-rel-type"),
      link_to_master: Boolean((document.getElementById("bulk-link-master") || {}).checked),
      rel_type_name: val("bulk-unused-reltype"),
      direction: val("bulk-unused-dir"),
      support_group_sys_id: val("bulk-sg"),
    };
  }
  bulkPreview();
}

async function confirmBulk() {
  const b = state.bulk;
  if (!b || b.phase !== "preview") return;
  const todo = bulkReadyItems();
  if (!todo.length) return;
  b.phase = "running";
  b.runCount = todo.length;
  setRemConfirmButton("Executing...", null, true);
  renderBulkModal();
  // Sequential writes: each remediation is re-planned server-side against the live state
  for (const it of todo) {
    try {
      const res = await apiCall("POST", "/api/remediate", bulkReqFor(it));
      it.result = res;
      applyRemediationResultToState(res);
    } catch (err) {
      it.result = { error: err.message };
    }
    renderBulkModal();
  }
  b.phase = "done";
  for (const it of todo) if (it.result && !it.result.error) state.sel[b.kind].delete(it.key);
  renderAllTabs();
  renderBulkModal();
  setRemConfirmButton("Close", closeRemModal, false);
}

async function rollbackBulk() {
  const b = state.bulk;
  if (!b) return;
  setRemConfirmButton("Rolling back...", null, true);
  const done = b.items.filter((it) => it.result && it.result.rollback_available && !it.result.rolled_back).reverse();
  const errors = [];
  for (const it of done) {
    try {
      const res = await apiCall("POST", "/api/rollback", { remediation_id: it.result.remediation_id });
      for (const cid of res.affected_ci_ids || []) delete state.remediatedCis[cid];
      for (const rid of res.affected_rel_ids || []) delete state.remediatedRels[rid];
      it.result.rolled_back = true;
    } catch (err) {
      errors.push(`${it.label}: ${err.message}`);
    }
  }
  await loadAuditLogIntoState();
  renderBulkModal();
  if (errors.length) {
    document.getElementById("rem-modal-body").insertAdjacentHTML("afterbegin", `<div class="warn-box">Rollback errors:<br>${errors.map(esc).join("<br>")}</div>`);
  }
  setRemConfirmButton("Close", closeRemModal, false);
}

function applyRemediationResultToState(res) {
  if (!res || !res.ok) return;
  for (const cid of res.affected_ci_ids || []) {
    state.remediatedCis[cid] = {
      effect: res.effect_summary || res.action_choice,
      module: res.module,
      dry_run: Boolean(res.dry_run),
      remediation_id: res.remediation_id,
    };
  }
  for (const rid of res.affected_rel_ids || []) {
    state.remediatedRels[rid] = {
      effect: res.effect_summary || res.action_choice,
      module: res.module,
      dry_run: Boolean(res.dry_run),
      remediation_id: res.remediation_id,
    };
  }
}

function closeRemModal() {
  closeDialog("rem-modal");
}

async function loadAuditLogIntoState() {
  if (!LIVE.enabled) return;
  try {
    const data = await apiCall("GET", "/api/audit-log");
    state.remediatedCis = {};
    state.remediatedRels = {};
    for (const e of data.entries || []) {
      if (e.kind === "remediation" && !e.rolled_back) {
        applyRemediationResultToState({ ok: true, ...e });
      }
    }
    renderAllTabs();
  } catch (e) {
    /* ignore */
  }
}

async function openJournalModal() {
  openDialog("journal-modal");
  const body = document.getElementById("journal-modal-body");
  body.innerHTML = '<div class="muted">Loading audit log...</div>';
  try {
    const data = await apiCall("GET", "/api/audit-log");
    const entries = (data.entries || []).slice().reverse();
    if (!entries.length) {
      body.innerHTML = '<div class="empty-msg">No operations logged yet.</div>';
      return;
    }
    body.innerHTML = entries
      .map((e) => {
        if (e.kind === "rollback") {
          return `<div style="padding:8px 0;border-bottom:1px solid var(--border)">
            <span class="badge b-info">ROLLBACK ${esc(e.rollback_id)}</span>
            <span class="muted">${esc(e.timestamp)}</span> — Rolled back <strong>${esc(e.target_remediation_id)}</strong>
          </div>`;
        }
        const tag = e.dry_run ? '<span class="badge b-rem-dry">Dry-run</span>' : (e.rolled_back ? '<span class="badge b-med">Rolled back</span>' : '<span class="badge b-rem-live">Live</span>');
        const rb = e.rollback_available
          ? `<button type="button" class="btn-sm btn-danger" data-action="rollback-id" data-rem-id="${esc(e.remediation_id)}">Undo (Rollback)</button>`
          : "";
        return `<div style="padding:8px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;gap:10px">
          <div>
            ${tag} <span class="badge b-info">${esc(e.module || "")}</span>
            <strong>${esc(e.remediation_id)}</strong> <span class="muted">${esc(e.timestamp)}</span>
            <div>${esc(e.summary)}</div>
          </div>
          ${rb}
        </div>`;
      })
      .join("");
  } catch (err) {
    body.innerHTML = `<div class="warn-box">Error: ${esc(err.message)}</div>`;
  }
}

function closeJournalModal() {
  closeDialog("journal-modal");
}

async function rollbackById(remId) {
  try {
    const res = await apiCall("POST", "/api/rollback", { remediation_id: remId });
    for (const cid of res.affected_ci_ids || []) delete state.remediatedCis[cid];
    for (const rid of res.affected_rel_ids || []) delete state.remediatedRels[rid];
    await loadAuditLogIntoState();
    if (isDialogOpen("journal-modal")) {
      openJournalModal();
    } else {
      closeRemModal();
    }
  } catch (err) {
    alert("Rollback error: " + err.message);
  }
}

// =========================================================================
// RE-AUDIT WITH LIVE PROGRESS (background job polled via /api/refresh/status)
// =========================================================================
const ra = { since: 0, stepIdx: 0, pct: 0, steps: [], sub: null, cnt: 0, timer: null, tick: null, elapsedS: 0, polledAt: 0, failures: 0 };

function buildReauditSteps() {
  const checks = new Set((DATA.meta && DATA.meta.enabled_checks) || []);
  // Weights approximate the relative duration of each phase (collection dominates).
  const steps = [{ label: "Data collection", marker: null, weight: 6 }];
  if (checks.has("relations")) steps.push({ label: "Relations & Lifecycle", marker: "Running engine [Relations", weight: 1 });
  if (checks.has("duplicates")) steps.push({ label: "Application Duplicates", marker: "Running engine [Application Duplicates", weight: 1 });
  if (checks.has("unused")) steps.push({ label: "Unused CIs", marker: "Running engine [Unused", weight: 2 });
  steps.push({ label: "Correlations & reports", marker: "Computing cross-audit", weight: 1 });
  steps.push({ label: "Finalizing", marker: "Reports generated", weight: 0.5 });
  return steps;
}

function fmtDuration(totalSecs) {
  const s = Math.max(0, Math.floor(totalSecs));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const mmss = `${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
  return h ? `${h}:${mmss}` : mmss;
}

function renderReauditSteps(finalState) {
  document.getElementById("ra-steps").innerHTML = ra.steps
    .map((st, i) => {
      let cls = "";
      let icon = "○";
      if (finalState === "done" || i < ra.stepIdx) { cls = "done"; icon = "✓"; }
      else if (i === ra.stepIdx) {
        if (finalState === "error") { cls = "failed"; icon = "✕"; }
        else { cls = "current"; icon = "●"; }
      }
      return `<li class="${cls}">${icon} ${esc(st.label)}</li>`;
    })
    .join("");
}

function setReauditPct(pct) {
  ra.pct = Math.max(ra.pct, Math.min(100, pct));
  document.getElementById("ra-fill").style.width = `${ra.pct.toFixed(1)}%`;
  document.getElementById("ra-pct").textContent = `${Math.floor(ra.pct)}%`;
}

function updateReauditElapsed() {
  const live = ra.polledAt ? (Date.now() - ra.polledAt) / 1000 : 0;
  document.getElementById("ra-elapsed").textContent = fmtDuration(ra.elapsedS + live);
}

function openReauditModal() {
  ra.since = 0;
  ra.stepIdx = 0;
  ra.pct = 0;
  ra.sub = null;
  ra.cnt = 0;
  ra.failures = 0;
  ra.elapsedS = 0;
  ra.polledAt = Date.now();
  ra.steps = buildReauditSteps();
  document.getElementById("ra-title").textContent = "Re-audit in progress...";
  document.getElementById("ra-log").innerHTML = "";
  document.getElementById("ra-error").style.display = "none";
  document.getElementById("ra-close-btn").style.display = "none";
  document.getElementById("ra-reload-btn").style.display = "none";
  const fill = document.getElementById("ra-fill");
  fill.className = "ra-fill running";
  fill.style.width = "0%";
  document.getElementById("ra-pct").textContent = "0%";
  document.getElementById("ra-step-label").textContent = "Starting...";
  renderReauditSteps(null);
  openDialog("reaudit-modal");
  clearInterval(ra.tick);
  ra.tick = setInterval(updateReauditElapsed, 1000);
}

function closeReauditModal() {
  clearTimeout(ra.timer);
  ra.timer = null;
  clearInterval(ra.tick);
  ra.tick = null;
  closeDialog("reaudit-modal");
  const btn = document.getElementById("btn-refresh");
  btn.disabled = false;
  btn.textContent = "Re-audit";
}

function appendReauditLines(lines) {
  if (!lines.length) return;
  const logEl = document.getElementById("ra-log");
  const atBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 30;
  const frag = document.createDocumentFragment();
  for (const ln of lines) {
    const div = document.createElement("div");
    div.innerHTML = `<span class="ra-t">[${fmtDuration(ln.t)}]</span> ${esc(ln.msg)}`;
    frag.appendChild(div);
  }
  logEl.appendChild(frag);
  while (logEl.childElementCount > 1500) logEl.removeChild(logEl.firstChild);
  if (atBottom) logEl.scrollTop = logEl.scrollHeight;
}

function advanceReauditProgress(lines) {
  for (const ln of lines) {
    const msg = String(ln.msg || "");
    for (let i = ra.steps.length - 1; i > ra.stepIdx; i--) {
      const mk = ra.steps[i].marker;
      if (mk && msg.includes(mk)) { ra.stepIdx = i; ra.sub = null; ra.cnt = 0; break; }
    }
    // Sub-progress inside the current phase: "Step a/b:" sub-phases, then "[x/y]" counters.
    const sm = msg.match(/^\s*Step (\d+)\/(\d+)\s*:/);
    if (sm && Number(sm[2]) > 0) {
      ra.sub = { a: Number(sm[1]), b: Number(sm[2]) };
      ra.cnt = 0;
      continue;
    }
    const cm = msg.match(/\[(?:[A-Za-z ]+ )?(\d+)\/(\d+)\]/) || msg.match(/chunks (\d+)\/(\d+)/);
    if (cm) {
      const a = Number(cm[1]);
      const b = Number(cm[2]);
      if (b > 0 && a <= b) ra.cnt = a / b;
    }
  }
  const total = ra.steps.reduce((s, st) => s + st.weight, 0);
  const before = ra.steps.slice(0, ra.stepIdx).reduce((s, st) => s + st.weight, 0);
  const within = ra.sub ? Math.min(1, (ra.sub.a - 1 + ra.cnt) / ra.sub.b) : ra.cnt;
  setReauditPct(Math.min(99, ((before + within * ra.steps[ra.stepIdx].weight) / total) * 100));
  const n = ra.steps.length;
  const last = lines.length ? lines[lines.length - 1].msg : null;
  document.getElementById("ra-step-label").textContent =
    `Step ${ra.stepIdx + 1}/${n}: ${ra.steps[ra.stepIdx].label}` + (last ? ` — ${String(last).trim().slice(0, 90)}` : "");
  renderReauditSteps(null);
}

function finishReaudit(data) {
  clearInterval(ra.tick);
  ra.elapsedS = data.elapsed_s || ra.elapsedS;
  ra.polledAt = 0;
  updateReauditElapsed();
  const fill = document.getElementById("ra-fill");
  fill.classList.remove("running");
  if (data.status === "done") {
    setReauditPct(100);
    renderReauditSteps("done");
    const res = data.result || {};
    const scoreTxt = res.global_score != null ? ` — Health score ${res.global_score}/100, ${res.multi_anomalies ?? 0} multi-anomaly CI(s)` : "";
    document.getElementById("ra-title").textContent = "Re-audit completed";
    document.getElementById("ra-step-label").textContent = `Completed${scoreTxt}. Reloading dashboard...`;
    document.getElementById("ra-reload-btn").style.display = "";
    setTimeout(() => window.location.reload(), 1500);
  } else {
    fill.classList.add("error");
    renderReauditSteps("error");
    document.getElementById("ra-title").textContent = "Re-audit failed";
    document.getElementById("ra-step-label").textContent = `Failed during: ${ra.steps[ra.stepIdx].label}`;
    const errEl = document.getElementById("ra-error");
    errEl.textContent = "Error: " + (data.error || "unknown error");
    errEl.style.display = "";
    document.getElementById("ra-close-btn").style.display = "";
  }
}

async function pollReaudit() {
  let data;
  try {
    data = await apiCall("POST", "/api/refresh/status", { since: ra.since });
    ra.failures = 0;
  } catch (err) {
    ra.failures += 1;
    if (ra.failures >= 5) {
      finishReaudit({ status: "error", error: "Lost contact with the local server: " + err.message });
    } else {
      ra.timer = setTimeout(pollReaudit, 2000);
    }
    return;
  }
  ra.since = data.next_since || ra.since;
  ra.elapsedS = data.elapsed_s || 0;
  ra.polledAt = Date.now();
  updateReauditElapsed();
  const lines = data.lines || [];
  appendReauditLines(lines);
  advanceReauditProgress(lines);
  if (data.status === "running") {
    ra.timer = setTimeout(pollReaudit, 1000);
  } else {
    finishReaudit(data);
  }
}

async function triggerRefresh() {
  const btn = document.getElementById("btn-refresh");
  btn.disabled = true;
  btn.textContent = "Re-auditing...";
  try {
    await apiCall("POST", "/api/refresh", {});
  } catch (err) {
    alert("Re-audit error: " + err.message);
    btn.disabled = false;
    btn.textContent = "Re-audit";
    return;
  }
  openReauditModal();
  pollReaudit();
}

async function resumeReauditIfRunning() {
  try {
    const data = await apiCall("POST", "/api/refresh/status", { since: 0 });
    if (data.status !== "running") return;
    document.getElementById("btn-refresh").disabled = true;
    openReauditModal();
    pollReaudit();
  } catch (err) {
    // Older server or transient error: no progress resume.
  }
}

// =========================================================================
// MULTI-SELECT CHECKBOX DROPDOWNS + INITIALIZATION
// =========================================================================
const msRegistry = {};
const SUPPORTS_POPOVER = typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");
const SUPPORTS_ANCHOR = typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("position-area: block-end");

function _positionPanelFallback(btn, panel) {
  const rect = btn.getBoundingClientRect();
  const panelW = Math.min(340, Math.max(240, rect.width));
  const left = Math.max(8, Math.min(rect.left, window.innerWidth - panelW - 8));
  let top = rect.bottom + 4;
  if (top + 280 > window.innerHeight && rect.top > 290) {
    top = Math.max(8, rect.top - 280);
  }
  panel.style.position = "fixed";
  panel.style.inset = "auto";
  panel.style.margin = "0";
  panel.style.left = `${left}px`;
  panel.style.top = `${top}px`;
}

function initMultiSelect(id, placeholder, rawOptions, onChange, preserveOrder = false) {
  const container = document.getElementById("ms-" + id);
  if (!container) return;

  const seen = new Set();
  const opts = [];
  for (const item of rawOptions || []) {
    const val = typeof item === "object" && item !== null ? String(item.value ?? "") : String(item ?? "");
    const lbl = typeof item === "object" && item !== null ? String(item.label ?? val) : val;
    if (!val.trim() || seen.has(val)) continue;
    seen.add(val);
    opts.push({ value: val, label: lbl });
  }
  if (!preserveOrder) {
    opts.sort((a, b) => a.label.localeCompare(b.label, "en"));
  }

  const prevSelected = msRegistry[id] ? msRegistry[id].selected : new Set();
  const kept = new Set(Array.from(prevSelected).filter((v) => seen.has(v)));

  const entry = {
    id,
    placeholder,
    options: opts,
    selected: kept,
    onChange,
  };
  msRegistry[id] = entry;

  const popId = "ms-pop-" + id;
  const searchHtml = opts.length > 6
    ? `<input type="text" class="ms-search" placeholder="Filter list..." data-input-action="ms-filter" data-ms-id="${esc(id)}">`
    : "";
  const optsHtml = opts.length
    ? opts
        .map(
          (o) => `<label class="ms-opt" data-lbl="${esc(o.label.toLowerCase())}">
            <input type="checkbox" value="${esc(o.value)}" ${kept.has(o.value) ? "checked" : ""} data-change-action="ms-checkbox" data-ms-id="${esc(id)}">
            <span class="ms-opt-lbl" title="${esc(o.label)}">${esc(o.label)}</span>
            <span class="ms-opt-cnt" title="Matching results">0</span>
          </label>`
        )
        .join("")
    : '<div class="muted" style="padding:6px;font-size:12px">No options</div>';

  container.innerHTML = `
    <button type="button" class="ms-trigger" id="${esc(id)}-btn" popovertarget="${esc(popId)}">
      <span class="ms-trigger-lbl">${esc(placeholder)}</span>
      <span aria-hidden="true">▾</span>
    </button>
    <div id="${esc(popId)}" popover="auto" class="ms-panel">
      <div class="ms-head">
        ${searchHtml}
        <div class="ms-actions">
          <button type="button" class="btn-sm" data-action="ms-all" data-ms-id="${esc(id)}">All</button>
          <button type="button" class="btn-sm" data-action="ms-clear" data-ms-id="${esc(id)}">Clear</button>
        </div>
      </div>
      <div class="ms-list" id="${esc(id)}-list">${optsHtml}</div>
    </div>
  `;

  const countRefs = new Map();
  const listEl = document.getElementById(id + "-list");
  if (listEl) {
    listEl.querySelectorAll(".ms-opt").forEach((lbl) => {
      const cb = lbl.querySelector('input[type="checkbox"]');
      const countEl = lbl.querySelector(".ms-opt-cnt");
      if (cb) countRefs.set(cb.value, { rowEl: lbl, countEl });
    });
  }
  entry.countRefs = countRefs;

  const btn = document.getElementById(id + "-btn");
  const panel = document.getElementById(popId);
  if (SUPPORTS_POPOVER) {
    panel.addEventListener("toggle", (ev) => {
      if (ev.newState === "open" && !SUPPORTS_ANCHOR) {
        _positionPanelFallback(btn, panel);
      }
    });
  } else {
    panel.removeAttribute("popover");
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const wasOpen = panel.classList.contains("ms-fallback-open");
      document.querySelectorAll(".ms-panel.ms-fallback-open").forEach((p) => p.classList.remove("ms-fallback-open"));
      if (!wasOpen) {
        _positionPanelFallback(btn, panel);
        panel.classList.add("ms-fallback-open");
      }
    });
    panel.addEventListener("click", (ev) => ev.stopPropagation());
  }

  updateMultiSelectTrigger(id);
}

if (!SUPPORTS_POPOVER && typeof document !== "undefined") {
  document.addEventListener("click", () => {
    document.querySelectorAll(".ms-panel.ms-fallback-open").forEach((p) => p.classList.remove("ms-fallback-open"));
  });
}

function getMultiSelectValues(id) {
  const entry = msRegistry[id];
  return entry ? entry.selected : new Set();
}

function updateMultiSelectTrigger(id) {
  const entry = msRegistry[id];
  const btn = document.getElementById(id + "-btn");
  if (!entry || !btn) return;
  const lblSpan = btn.querySelector(".ms-trigger-lbl");
  const selVals = Array.from(entry.selected);
  if (!selVals.length) {
    lblSpan.textContent = entry.placeholder;
    btn.classList.remove("has-sel");
    btn.title = entry.placeholder;
  } else if (selVals.length === 1) {
    const opt = entry.options.find((o) => o.value === selVals[0]);
    const txt = opt ? opt.label : selVals[0];
    lblSpan.textContent = txt;
    btn.classList.add("has-sel");
    btn.title = `${entry.placeholder} : ${txt}`;
  } else {
    const labels = selVals.map((v) => {
      const opt = entry.options.find((o) => o.value === v);
      return opt ? opt.label : v;
    });
    lblSpan.textContent = `${entry.placeholder} (${selVals.length})`;
    btn.classList.add("has-sel");
    btn.title = `${entry.placeholder} : ${labels.join(", ")}`;
  }
}

function updateMultiSelectCounts(id, countsMap) {
  const entry = msRegistry[id];
  if (!entry || !entry.countRefs) return;
  for (const [val, ref] of entry.countRefs.entries()) {
    const n = (countsMap && countsMap.get(val)) || 0;
    const txt = String(n);
    if (ref.countEl && ref.countEl.textContent !== txt) {
      ref.countEl.textContent = txt;
    }
    if (ref.rowEl) ref.rowEl.classList.toggle("is-zero", n === 0);
  }
}

function filterWithFacets(items, basePredicate, facets, updateCounts = false) {
  const activeFacets = facets.filter((f) => f.selected.size > 0);
  const countsById = updateCounts ? new Map(facets.map((f) => [f.id, new Map()])) : null;
  const matchedRows = [];

  for (const item of items) {
    if (basePredicate && !basePredicate(item)) continue;

    let failedFacet = null;
    let failedCount = 0;
    for (const f of activeFacets) {
      const raw = f.getValues(item);
      let ok;
      if (Array.isArray(raw)) {
        ok = raw.some((v) => v != null && v !== "" && f.selected.has(String(v)));
      } else {
        ok = raw != null && raw !== "" && f.selected.has(String(raw));
      }
      if (!ok) {
        failedCount++;
        failedFacet = f;
        if (!updateCounts || failedCount > 1) break;
      }
    }

    if (failedCount === 0) matchedRows.push(item);

    if (updateCounts && failedCount <= 1) {
      const targets = failedCount === 0 ? facets : [failedFacet];
      for (const f of targets) {
        const cmap = countsById.get(f.id);
        const raw = f.getValues(item);
        if (Array.isArray(raw)) {
          const seen = new Set();
          for (const v of raw) {
            if (v == null || v === "") continue;
            const sv = String(v);
            if (seen.has(sv)) continue;
            seen.add(sv);
            cmap.set(sv, (cmap.get(sv) || 0) + 1);
          }
        } else if (raw != null && raw !== "") {
          const sv = String(raw);
          cmap.set(sv, (cmap.get(sv) || 0) + 1);
        }
      }
    }
  }

  if (updateCounts) {
    for (const f of facets) {
      updateMultiSelectCounts(f.id, countsById.get(f.id));
    }
  }
  return matchedRows;
}

function _syncMultiSelectCheckboxes(id) {
  const entry = msRegistry[id];
  const listEl = document.getElementById(id + "-list");
  if (!entry || !listEl) return;
  listEl.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
    cb.checked = entry.selected.has(cb.value);
  });
}

function onMultiSelectCheckbox(id, value, checked) {
  const entry = msRegistry[id];
  if (!entry) return;
  if (checked) entry.selected.add(value);
  else entry.selected.delete(value);
  updateMultiSelectTrigger(id);
  if (entry.onChange) entry.onChange();
  syncUrlHash();
}

function filterMultiSelectOptions(id, term) {
  const listEl = document.getElementById(id + "-list");
  if (!listEl) return;
  const q = (term || "").trim().toLowerCase();
  listEl.querySelectorAll(".ms-opt").forEach((lbl) => {
    const txt = lbl.dataset.lbl || "";
    lbl.style.display = !q || txt.includes(q) ? "" : "none";
  });
}

function selectAllVisibleMulti(id) {
  const entry = msRegistry[id];
  const listEl = document.getElementById(id + "-list");
  if (!entry || !listEl) return;
  listEl.querySelectorAll(".ms-opt").forEach((lbl) => {
    if (lbl.style.display === "none") return;
    const cb = lbl.querySelector('input[type="checkbox"]');
    if (cb) {
      cb.checked = true;
      entry.selected.add(cb.value);
    }
  });
  updateMultiSelectTrigger(id);
  if (entry.onChange) entry.onChange();
  syncUrlHash();
}

function clearMultiSelect(id, silent = false) {
  const entry = msRegistry[id];
  if (!entry) return;
  entry.selected.clear();
  _syncMultiSelectCheckboxes(id);
  updateMultiSelectTrigger(id);
  if (!silent && entry.onChange) entry.onChange();
  if (!silent) syncUrlHash();
}

function setMultiSelectValues(id, values) {
  const entry = msRegistry[id];
  if (!entry) return;
  const valid = new Set(entry.options.map((o) => o.value));
  entry.selected.clear();
  for (const v of values || []) {
    if (valid.has(v)) entry.selected.add(v);
  }
  _syncMultiSelectCheckboxes(id);
  updateMultiSelectTrigger(id);
}

function toggleMultiSelectValue(id, value) {
  const entry = msRegistry[id];
  if (!entry) return;
  if (entry.selected.has(value)) entry.selected.delete(value);
  else entry.selected.add(value);
  _syncMultiSelectCheckboxes(id);
  updateMultiSelectTrigger(id);
}

function resetFilters(section) {
  if (debouncedSearch[section]) debouncedSearch[section].cancel();
  if (section === "ov") {
    document.getElementById("ov-search").value = "";
    ["ov-sg", "ov-cls", "ov-axes"].forEach((id) => clearMultiSelect(id, true));
    state.ovPage = 1;
    renderOverviewTables();
  } else if (section === "lc") {
    document.getElementById("lc-search").value = "";
    document.getElementById("lc-multi-only").checked = false;
    ["lc-sev", "lc-rule", "lc-cls", "lc-sg"].forEach((id) => clearMultiSelect(id, true));
    state.lcPage = 1;
    renderLifecycleTable();
  } else if (section === "rl") {
    document.getElementById("rl-search").value = "";
    ["rl-sev", "rl-rule", "rl-sg"].forEach((id) => clearMultiSelect(id, true));
    state.rlPage = 1;
    renderRelationsTable();
  } else if (section === "dup") {
    document.getElementById("dup-search").value = "";
    document.getElementById("dup-multi-only").checked = false;
    ["dup-cat", "dup-scope", "dup-cls", "dup-sg"].forEach((id) => clearMultiSelect(id, true));
    state.dupPage = 1;
    renderDuplicatesTab();
  } else if (section === "un") {
    document.getElementById("un-search").value = "";
    document.getElementById("un-caution-only").checked = false;
    document.getElementById("un-multi-only").checked = false;
    ["un-verdict", "un-fam", "un-cls", "un-sg", "un-prio"].forEach((id) => clearMultiSelect(id, true));
    state.unPage = 1;
    renderUnusedTab();
  }
  syncUrlHash();
}

// =========================================================================
// DARK MODE TOGGLE (2-state comfort override, synced via <meta name="color-scheme">)
// =========================================================================
const COLOR_SCHEME_KEY = "cmdb-checker-color-scheme";

function getStoredColorScheme() {
  try {
    const v = localStorage.getItem(COLOR_SCHEME_KEY);
    return v === "light" || v === "dark" ? v : null;
  } catch {
    return null;
  }
}

function applyColorSchemeMeta(stored) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = stored || "light dark";
}

function toggleColorScheme() {
  const sysDark = typeof window !== "undefined" && typeof window.matchMedia === "function"
    && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const sysScheme = sysDark ? "dark" : "light";
  const stored = getStoredColorScheme();
  const rendered = stored || sysScheme;
  const target = rendered === "dark" ? "light" : "dark";
  const nextStored = target === sysScheme ? null : target;
  try {
    if (nextStored === null) localStorage.removeItem(COLOR_SCHEME_KEY);
    else localStorage.setItem(COLOR_SCHEME_KEY, nextStored);
  } catch {
    // Ignore storage errors (private mode / blocked site data)
  }
  applyColorSchemeMeta(nextStored);
}

// =========================================================================
// URL HASH FILTER PERSISTENCE
// =========================================================================
const HASH_SEARCH_IDS = { ov: "ov-search", lc: "lc-search", rl: "rl-search", dup: "dup-search", un: "un-search" };
const HASH_CHECK_IDS = {
  lc_multi: "lc-multi-only",
  dup_multi: "dup-multi-only",
  un_caution: "un-caution-only",
  un_multi: "un-multi-only",
};

function serializeFilterStateToHash(st, searches, checks, msMap) {
  const params = new URLSearchParams();
  if (st.activeTab && st.activeTab !== "overview") params.set("tab", st.activeTab);
  if (st.relSubtab && st.relSubtab !== "lc") params.set("relSub", st.relSubtab);
  if (st.unusedSubtab && st.unusedSubtab !== "all") params.set("unSub", st.unusedSubtab);
  for (const [k, val] of Object.entries(searches || {})) {
    const t = String(val || "").trim();
    if (t) params.set(`${k}_q`, t);
  }
  for (const [k, checked] of Object.entries(checks || {})) {
    if (checked) params.set(k, "1");
  }
  for (const id of Object.keys(msMap || {}).sort()) {
    const entry = msMap[id];
    const sel = entry && entry.selected ? Array.from(entry.selected).sort() : [];
    for (const v of sel) params.append(id, v);
  }
  return params.toString();
}

function parseFilterStateFromHash(hashStr) {
  const raw = String(hashStr || "").replace(/^#/, "");
  const params = new URLSearchParams(raw);
  const searches = {};
  for (const k of Object.keys(HASH_SEARCH_IDS)) {
    const v = params.get(`${k}_q`);
    if (v !== null) searches[k] = v;
  }
  const checks = {};
  for (const k of Object.keys(HASH_CHECK_IDS)) {
    checks[k] = params.get(k) === "1";
  }
  const multi = {};
  const reserved = new Set([
    "tab", "relSub", "unSub",
    ...Object.keys(HASH_SEARCH_IDS).map((k) => `${k}_q`),
    ...Object.keys(HASH_CHECK_IDS),
  ]);
  for (const key of new Set(params.keys())) {
    if (reserved.has(key)) continue;
    multi[key] = params.getAll(key);
  }
  return {
    tab: params.get("tab") || "overview",
    relSub: params.get("relSub") || "lc",
    unSub: params.get("unSub") || "all",
    searches,
    checks,
    multi,
  };
}

function syncUrlHash() {
  if (state.restoringHash || typeof window === "undefined" || !window.history || !window.history.replaceState) return;
  const searches = {};
  for (const [k, id] of Object.entries(HASH_SEARCH_IDS)) {
    const el = document.getElementById(id);
    if (el) searches[k] = el.value;
  }
  const checks = {};
  for (const [k, id] of Object.entries(HASH_CHECK_IDS)) {
    const el = document.getElementById(id);
    if (el) checks[k] = el.checked;
  }
  const h = serializeFilterStateToHash(state, searches, checks, msRegistry);
  try {
    const base = window.location.pathname + window.location.search;
    window.history.replaceState(null, "", h ? `#${h}` : base);
  } catch {
    // Ignore history API restrictions in restricted origins
  }
}

function restoreUrlHash() {
  if (typeof window === "undefined" || !window.location || !window.location.hash) return;
  const parsed = parseFilterStateFromHash(window.location.hash);
  state.restoringHash = true;
  try {
    for (const [k, id] of Object.entries(HASH_SEARCH_IDS)) {
      if (parsed.searches[k] != null) {
        const el = document.getElementById(id);
        if (el) el.value = parsed.searches[k];
      }
    }
    for (const [k, id] of Object.entries(HASH_CHECK_IDS)) {
      const el = document.getElementById(id);
      if (el) el.checked = Boolean(parsed.checks[k]);
    }
    for (const [id, vals] of Object.entries(parsed.multi)) {
      if (msRegistry[id]) setMultiSelectValues(id, vals);
    }
    if (DATA.relations && (parsed.relSub === "lc" || parsed.relSub === "rel")) {
      switchRelSubtab(parsed.relSub);
    }
    if (DATA.unused && (parsed.unSub === "all" || parsed.unSub === "isl")) {
      switchUnusedSubtab(parsed.unSub);
    }
    const allowedTabs = new Set(["overview"]);
    if (DATA.relations) allowedTabs.add("relations");
    if (DATA.duplicates) allowedTabs.add("duplicates");
    if (DATA.unused) allowedTabs.add("unused");
    if (allowedTabs.has(parsed.tab)) {
      state.activeTab = parsed.tab;
      document.querySelectorAll(".nav-tab").forEach((b) => {
        const active = b.dataset.tab === parsed.tab;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + parsed.tab));
    }
  } finally {
    state.restoringHash = false;
  }
}

// =========================================================================
// CENTRALIZED EVENT DELEGATION (zero inline on*= handlers)
// =========================================================================
const EXPORT_ACTIONS = {
  multi: exportMultiCsv,
  lc: exportLifecycleFilteredCsv,
  rl: exportRelationsFilteredCsv,
  dup: exportDuplicatesFilteredCsv,
  un: exportUnusedFilteredCsv,
};

function setupEventDelegation() {
  if (state.delegationBound || typeof document === "undefined") return;
  state.delegationBound = true;

  document.addEventListener("click", (ev) => {
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-action]") : null;
    if (!el) return;
    const action = el.dataset.action;

    if (action === "toggle-dup-group" || action === "toggle-island-group") {
      if (ev.target.closest("a[href], input, button")) return;
      if (action === "toggle-dup-group") toggleDupGroup(el.dataset.groupId);
      else toggleIslandGroup(el.dataset.clusterId);
      return;
    }

    if (action === "jump-sg") {
      ev.preventDefault();
      jumpToSupportGroup(el.dataset.sg);
      return;
    }
    if (action === "switch-tab") switchTab(el.dataset.tab);
    else if (action === "switch-rel-subtab") switchRelSubtab(el.dataset.subtab);
    else if (action === "switch-unused-subtab") switchUnusedSubtab(el.dataset.subtab);
    else if (action === "toggle-theme") toggleColorScheme();
    else if (action === "open-journal") openJournalModal();
    else if (action === "close-journal-modal") closeJournalModal();
    else if (action === "trigger-refresh") triggerRefresh();
    else if (action === "close-reaudit-modal") closeReauditModal();
    else if (action === "reload-page") window.location.reload();
    else if (action === "close-rem-modal") closeRemModal();
    else if (action === "rem-confirm") {
      const fn = state.remConfirmHandler || confirmRemModal;
      fn();
    }
    else if (action === "export-csv") {
      const fn = EXPORT_ACTIONS[el.dataset.export];
      if (fn) fn();
    }
    else if (action === "reset-filters") resetFilters(el.dataset.section);
    else if (action === "paginate") goPage(el.dataset.section, el.dataset.page);
    else if (action === "toggle-missing-rels") toggleMissingRels();
    else if (action === "expand-dup") expandAllDupGroups();
    else if (action === "collapse-dup") collapseAllDupGroups();
    else if (action === "expand-isl") expandAllIslands();
    else if (action === "collapse-isl") collapseAllIslands();
    else if (action === "copy-dup-teams") copyGroupForTeams(el.dataset.groupId);
    else if (action === "toggle-unused-verdict") toggleUnusedVerdict(el.dataset.verdict);
    else if (action === "open-rel-modal") openRelModal(el.dataset.findingId);
    else if (action === "open-dup-missing-modal") openDupMissingModal(el.dataset.bsId, el.dataset.baId);
    else if (action === "open-dup-member-modal") openDupMemberModal(el.dataset.groupId, el.dataset.ciId);
    else if (action === "open-unused-ci-modal") openUnusedCiModal(el.dataset.ciId);
    else if (action === "open-unused-island-modal") openUnusedIslandModal(el.dataset.clusterId);
    else if (action === "open-bulk") openBulkModal(el.dataset.kind);
    else if (action === "clear-sel") clearSel(el.dataset.kind);
    else if (action === "retry-sg") retryAssignableGroups();
    else if (action === "rollback-id") rollbackById(el.dataset.remId);
    else if (action === "rollback-bulk") rollbackBulk();
    else if (action === "ms-all") selectAllVisibleMulti(el.dataset.msId);
    else if (action === "ms-clear") clearMultiSelect(el.dataset.msId);
  });

  document.addEventListener("change", (ev) => {
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-change-action]") : null;
    if (!el) return;
    const action = el.dataset.changeAction;
    if (action === "filter-check") {
      const sec = el.dataset.section;
      if (sec === "lc") { state.lcPage = 1; renderLifecycleTable(); }
      else if (sec === "dup") { state.dupPage = 1; renderDuplicatesTab(); }
      else if (sec === "un") { state.unPage = 1; renderUnusedTable(); }
      syncUrlHash();
    } else if (action === "sel-page") toggleSelPage(el.dataset.kind, el.checked);
    else if (action === "sel-row") toggleSel(el.dataset.kind, el.dataset.key, el.checked);
    else if (action === "sel-group") toggleSelGroup(el.dataset.group, el.checked);
    else if (action === "modal-field") onModalFieldChange();
    else if (action === "bulk-field") onBulkFieldChange(el.dataset.recompute === "1");
    else if (action === "ms-checkbox") onMultiSelectCheckbox(el.dataset.msId, el.value, el.checked);
  });

  document.addEventListener("input", (ev) => {
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-input-action]") : null;
    if (!el) return;
    const action = el.dataset.inputAction;
    if (action === "search") onSearchInput(el.dataset.section);
    else if (action === "ci-picker-filter") filterCiPicker(el.dataset.pickerId, el.value);
    else if (action === "ms-filter") filterMultiSelectOptions(el.dataset.msId, el.value);
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-keydown-action]") : null;
    if (!el || ev.target !== el) return;
    const action = el.dataset.keydownAction;
    ev.preventDefault();
    if (action === "toggle-dup-group") toggleDupGroup(el.dataset.groupId);
    else if (action === "toggle-island-group") toggleIslandGroup(el.dataset.clusterId);
  });

  if (typeof window !== "undefined") {
    window.addEventListener("storage", (ev) => {
      if (ev.key === COLOR_SCHEME_KEY) {
        applyColorSchemeMeta(getStoredColorScheme());
      }
    });
  }
}

// =========================================================================
// GZIP+BASE64 PAYLOAD DECOMPRESSION BOOTSTRAP
// =========================================================================
async function decodeGzipBase64Json(b64) {
  const binStr = atob(b64);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  const text = await new Response(stream).text();
  return JSON.parse(text);
}

async function bootstrapDashboard() {
  try {
    if (DATA === null && typeof DATA_GZ_B64 === "string" && DATA_GZ_B64) {
      DATA = await decodeGzipBase64Json(DATA_GZ_B64);
    }
    initDashboard();
  } catch (err) {
    const meta = document.getElementById("topbar-meta");
    if (meta) meta.textContent = `Failed to load dashboard data: ${err && err.message ? err.message : String(err)}`;
    console.error(err);
  }
}

function renderAllTabs() {
  state.dirtyTabs = new Set(["overview", "relations", "duplicates", "unused"]);
  renderTab(state.activeTab);
  updateSortHeaders();
}

function initDashboard() {
  const m = DATA.meta || {};
  document.getElementById("topbar-meta").textContent =
    `${m.source_label || ""} • Generated on ${m.generated_at || ""} • Checks: ${(m.enabled_checks || []).join(", ")}`;

  const pill = document.getElementById("mode-pill");
  if (LIVE.enabled) {
    document.getElementById("btn-journal").style.display = "";
    document.getElementById("btn-refresh").style.display = "";
    document.querySelectorAll(".col-action").forEach((c) => { c.style.display = ""; });
    if (LIVE.dry_run) {
      pill.textContent = "Local server — SIMULATION (dry-run)";
      pill.className = "mode-pill mode-dry";
    } else {
      pill.textContent = "Local server — LIVE WRITES";
      pill.className = "mode-pill mode-live";
    }
  }

  document.getElementById("cnt-tab-overview").textContent = String((DATA.multi_anomalies || []).length);

  if (!DATA.relations) {
    document.getElementById("nav-relations").style.display = "none";
  } else {
    const lc = DATA.relations.lifecycle_findings || [];
    const rl = DATA.relations.relation_findings || [];
    document.getElementById("cnt-tab-relations").textContent = String(lc.length + rl.length);
    const onLc = () => { state.lcPage = 1; renderLifecycleTable(); };
    const onRl = () => { state.rlPage = 1; renderRelationsTable(); };
    initMultiSelect("lc-sev", "Severities", lc.map((f) => f.severity), onLc);
    initMultiSelect("lc-rule", "Rules", lc.map((f) => f.rule_id), onLc);
    initMultiSelect("lc-cls", "Classes", lc.map((f) => f.ci_class_label), onLc);
    initMultiSelect("lc-sg", "Support Groups", lc.map((f) => f.support_group || "(Unassigned)"), onLc);
    initMultiSelect("rl-sev", "Severities", rl.map((f) => f.severity), onRl);
    initMultiSelect("rl-rule", "Rules", rl.map((f) => f.rule_id), onRl);
    initMultiSelect(
      "rl-sg",
      "Support Groups",
      rl.flatMap((f) => {
        const sgs = [f.parent_support_group, f.child_support_group].filter(Boolean);
        return sgs.length ? sgs : ["(Unassigned)"];
      }),
      onRl
    );
  }

  if (!DATA.duplicates) {
    document.getElementById("nav-duplicates").style.display = "none";
  } else {
    const grps = DATA.duplicates.enriched_groups || [];
    document.getElementById("cnt-tab-duplicates").textContent = String(grps.length);
    const onDup = () => { state.dupPage = 1; renderDuplicatesTab(); };
    initMultiSelect("dup-cat", "Categories", grps.map((g) => g.category), onDup);
    initMultiSelect("dup-scope", "Scopes", grps.map((g) => g.scope_type), onDup);
    initMultiSelect("dup-cls", "Classes", grps.flatMap((g) => g.classes_involved || []), onDup);
    initMultiSelect(
      "dup-sg",
      "Support Groups",
      grps.flatMap((g) => g.members.map((mm) => mm.support_group || "(Unassigned)")),
      onDup
    );
    state.expandedDupGroups = new Set(grps.slice(0, 5).map((g) => g.group_id));
  }

  if (!DATA.unused) {
    document.getElementById("nav-unused").style.display = "none";
  } else {
    const rows = DATA.unused.rows || [];
    const islands = DATA.unused.islands || [];
    state.expandedIslands = new Set(islands.slice(0, 5).map((isl) => isl.cluster_id));
    document.getElementById("cnt-tab-unused").textContent = String((DATA.unused.stats || {}).candidates_count || 0);
    const onUn = () => { state.unPage = 1; renderUnusedTab(); };
    const verdictOrder = [
      "1 - Retire Recommended",
      "2 - Inactive Island to Review",
      "3 - Isolated but Used",
      "4 - Protected (Recent)",
      "5 - Useful / Active",
    ];
    const presentVerdicts = new Set(rows.map((r) => r.verdict));
    const prioOrder = ["High", "Medium", "To Validate", "—"];
    const presentPrios = new Set(rows.map((r) => r.retirement_priority));
    initMultiSelect("un-verdict", "Verdicts", verdictOrder.filter((v) => presentVerdicts.has(v)), onUn, true);
    initMultiSelect("un-fam", "Families", rows.map((r) => r.class_family), onUn);
    initMultiSelect("un-cls", "Classes", rows.map((r) => r.sys_class_name), onUn);
    initMultiSelect("un-sg", "Support Groups", rows.map((r) => r.support_group || "(Unassigned)"), onUn);
    initMultiSelect("un-prio", "Priorities", prioOrder.filter((p) => presentPrios.has(p)), onUn, true);
  }

  const onOv = () => { state.ovPage = 1; renderOverviewTables(); };
  initMultiSelect("ov-sg", "Support Groups", (DATA.multi_anomalies || []).map((r) => r.support_group || "(Unassigned)"), onOv);
  initMultiSelect("ov-cls", "Classes", (DATA.multi_anomalies || []).map((r) => r.sys_class_name), onOv);
  initMultiSelect(
    "ov-axes",
    "Axes",
    [{ value: "3", label: "3 simultaneous axes" }, { value: "2", label: "2 axes" }],
    onOv,
    true
  );

  setupDialogLightDismissFallback();
  const raDlg = document.getElementById("reaudit-modal");
  if (raDlg) {
    raDlg.addEventListener("cancel", (ev) => {
      const closeBtn = document.getElementById("ra-close-btn");
      const finished = closeBtn && closeBtn.style.display !== "none";
      if (!finished) ev.preventDefault();
    });
  }
  setupEventDelegation();
  buildSearchIndexes();
  restoreUrlHash();
  renderAllTabs();
  if (LIVE.enabled) {
    loadAuditLogIntoState();
    resumeReauditIfRunning();
  }
}

if (typeof document !== "undefined") {
  bootstrapDashboard();
}
