// Dashboard view presets (#142) — the saved panel layouts an analyst switches between, and
// applying one to the page (#415 tier 3).
//
// SPLIT FROM THE .env SETTINGS CODE that shared its heading. The cohesion check reported clusters
// of 12, 6, 3 and 1; the 12 is this, and the rest are the settings save path.
//
// NOT the "Dashboard Views editor (#142)" already extracted — that edits the presets, this applies
// them. Same issue number, different feature.
(function () {
  // ── Timeline row display toggles ───────────────────────────────────────────
  // Per-browser choice of which sub-elements appear in each forensic-timeline event row.
  // Timeline row display toggles moved to js/dashboard-timeline-display.js (#415 tier 3).
  // re-arranges panels (reusing the section show/hide + order machinery above) and applies a
  // severity / top-N filter to the findings list and forensic timeline. The choice is remembered
  // per-case in this browser. "Custom" = no preset (your own layout, no view filter).
  // (DASHBOARD_VIEWS is up top with the render-state globals; the active view is in DfirState.)
  const RT_FRIENDLY = {
    standard: "Standard",
    "executive-brief": "Executive Brief",
    "technical-detailed": "Technical Detailed",
    "threat-hunt-summary": "Threat Hunt Summary",
  };
  function viewStorageKey() {
    const c = (document.getElementById("caseId").value || "").trim();
    return c ? "dfir.dashView." + c : "";
  }
  function viewFilters() {
    const v = DfirState.activeView();
    return (v && v.filters) || {};
  }
  // True when a severity is at or above the active view's threshold. Fails OPEN (unknown
  // severity / no threshold → shown) — missing a real finding is worse than one extra row.
  //
  // `ev` is optional. Only the forensic timeline passes one, because only it has a row to ask
  // about; the findings list calls this with a severity alone and is unaffected.
  //
  // A PROMOTED ROW RIDES THROUGH THE FLOOR, exactly as it rides through the server's own cut in
  // companion/src/analysis/forensicGate.ts: "A promoted row stays regardless of severity: the
  // analyst put it here on purpose, and the cut exists to keep unreviewed telemetry out, not to
  // remove what an analyst asked to see" (#1432). A view's minSeverity is the same kind of
  // automatic floor — nobody clicked it for this particular row — so it makes the same
  // exception (#1554). Keep the two recognisably one rule.
  //
  // Lead and Executive keep their High floor and the intent behind it. What changes is that a row
  // somebody deliberately pulled in is no longer silently absent from those views: it arrives
  // wearing the "✓ Promoted" badge, which reads as "an analyst put this here", not as a
  // high-severity finding.
  function viewMeetsMinSev(sev, ev) {
    // A hand-entered (manual-) row rides through too, as it does the server's cut (#1919).
    if (ev && typeof keepsAnySeverity === "function" && keepsAnySeverity(ev)) return true;
    if (ev && typeof isPromotedEvent === "function" && isPromotedEvent(ev)) return true;
    const min = viewFilters().minSeverity;
    if (!min) return true;
    const mi = SEV.indexOf(min);
    if (mi < 0) return true;
    const si = SEV.indexOf(sev);
    if (si < 0) return true;
    return si <= mi;
  }
  function viewTopN() {
    const n = viewFilters().topN;
    return typeof n === "number" && n > 0 ? n : 0;
  }

  // Friendly name of the active view's matching report template ("" for a custom template id).
  function dashViewReportLabel() {
    const view = DfirState.activeView();
    if (!view || !view.reportTemplateId) return "";
    return RT_FRIENDLY[view.reportTemplateId] || "";
  }
  function updateDashViewButton() {
    const btn = document.getElementById("dashViewBtn");
    if (!btn) return;
    const view = DfirState.activeView();
    btn.classList.toggle("dv-on", !!view);
    // data-tip, not title — a native title draws a second bubble over the styled card.
    btn.dataset.tip = view
      ? `Dashboard view: ${view.name} — click to switch or edit`
      : "Dashboard view: Custom — click to choose a layout preset";
    // The button is icon-only: tooltips.js names it from data-tip once, at load, so keep the
    // screen-reader name in step with the view or it keeps announcing the first one. #2469
    btn.setAttribute("aria-label", `Dashboard view: ${view ? view.name : "Custom"}`);
  }
  function closeDashViewMenu() {
    const m = document.getElementById("dashViewMenu");
    if (m) {
      m.style.display = "none";
      m.classList.remove("dv-menu-left");
    }
    const b = document.getElementById("dashViewBtn");
    if (b) b.setAttribute("aria-expanded", "false");
  }
  // The menu is anchored to the button's right edge. When the toolbar wraps and the button lands at
  // the start of a row, that anchor pushes the menu past the left edge of the window (#3149). Measure
  // once it is displayed (a display:none element has no box) and open it to the right instead,
  // unless that would overflow the right edge, in which case the original anchor stays. A class flip
  // rather than px values, so text-size zoom cannot skew it. closeDashViewMenu() removes the class,
  // so every open measures afresh.
  function keepDashViewMenuOnScreen(m) {
    const margin = 8;
    if (m.getBoundingClientRect().left >= margin) return;
    m.classList.add("dv-menu-left");
    if (m.getBoundingClientRect().right > window.innerWidth - margin)
      m.classList.remove("dv-menu-left");
  }
  // Opening with the keyboard has to land focus INSIDE the menu: the key handler below is attached
  // to the menu, so while focus sits on the trigger the arrow keys never reach it. Prefers the
  // active view so the menu opens on the entry that is currently in effect. #879
  function focusFirstDashViewItem() {
    const m = document.getElementById("dashViewMenu");
    if (!m) return;
    const items = [...m.querySelectorAll(".dv-item")];
    if (!items.length) return;
    (items.find((el) => el.classList.contains("dv-active")) || items[0]).focus();
  }

  // Arrow keys move between entries, Home/End jump to the ends, Escape closes and hands focus back
  // to the trigger. Enter and Space need no handling — the entries are real <button>s, so the
  // browser activates them and the existing click listener runs. #879
  function dashViewMenuKeydown(ev) {
    const menu = document.getElementById("dashViewMenu");
    if (!menu) return;
    const items = [...menu.querySelectorAll(".dv-item")];
    if (!items.length) return;
    const at = items.indexOf(document.activeElement);
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeDashViewMenu();
      const b = document.getElementById("dashViewBtn");
      if (b) b.focus();
      return;
    }
    let next = -1;
    if (ev.key === "ArrowDown") next = at < 0 ? 0 : (at + 1) % items.length;
    else if (ev.key === "ArrowUp") next = at <= 0 ? items.length - 1 : at - 1;
    else if (ev.key === "Home") next = 0;
    else if (ev.key === "End") next = items.length - 1;
    if (next < 0) return;
    ev.preventDefault();
    items[next].focus();
  }

  // Build the popover: Custom + every view (active ticked), then a divider, the matching-report
  // action (only when the active view has one), and "Edit views…".
  function renderDashViewMenu() {
    const m = document.getElementById("dashViewMenu");
    if (!m) return;
    const tick = (on) => `<span class="dv-tick">${on ? "✓" : ""}</span>`;
    const rows = [];
    const view = DfirState.activeView();
    rows.push(
      `<button type="button" role="menuitem" class="dv-item ${!view ? "dv-active" : ""}" data-view="">${tick(!view)}Custom <small>(your layout)</small></button>`,
    );
    for (const v of DASHBOARD_VIEWS) {
      const active = !!view && view.id === v.id;
      const tag = v.customized
        ? " <small>(edited)</small>"
        : v.builtIn
          ? ""
          : " <small>(custom)</small>";
      rows.push(
        `<button type="button" role="menuitem" class="dv-item ${active ? "dv-active" : ""}" data-view="${escAttr(v.id)}" title="${escAttr(v.description || "")}">${tick(active)}${esc(v.name)}${tag}</button>`,
      );
    }
    if (dashViewsLoadFail) rows.push(`<div role="status"><small>${esc(dashViewsLoadFail)}</small></div>`); // #3502
    rows.push(`<div class="dv-sep" role="separator"></div>`);
    // Say where the template comes from (this view) and that clicking it also changes the case's
    // saved report template — the old "Generate Standard report" read as an unrelated item.
    if (view && view.reportTemplateId) {
      const tplName = dashViewReportLabel();
      const tplText = tplName ? `${tplName} template` : "its paired template";
      const tip =
        `Generates the Markdown + HTML report with ${tplText} and sets it as this case's ` +
        "report template. For PDF or Word, use the Export menu.";
      rows.push(
        `<button type="button" role="menuitem" class="dv-item dv-item-action" data-action="report" title="${escAttr(tip)}">↳ Report for this view${tplName ? ` <small>(${esc(tplName)} template)</small>` : ""}</button>`,
      );
    }
    rows.push(
      `<button type="button" role="menuitem" class="dv-item dv-item-action" data-action="edit">✎ Edit views…</button>`,
    );
    m.innerHTML = rows.join("");
    // Same function reference every render, so repeated calls do not stack listeners.
    m.addEventListener("keydown", dashViewMenuKeydown);
    m.querySelectorAll(".dv-item").forEach((el) =>
      el.addEventListener("click", () => {
        const action = el.dataset.action;
        if (action === "edit") {
          closeDashViewMenu();
          openDashViewEditor();
          return;
        }
        if (action === "report") {
          closeDashViewMenu();
          generateViewReport();
          return;
        }
        const id = el.dataset.view;
        const v = id ? DASHBOARD_VIEWS.find((x) => x.id === id) : null;
        closeDashViewMenu();
        applyDashboardView(v, { persist: true, rerender: true });
      }),
    );
  }
  function openDashViewEditor() {
    openSettingsTab("dashboard-views");
  }
  // Set the per-case report template to the active view's match, then fire the normal report export.
  async function generateViewReport() {
    const view = DfirState.activeView();
    if (!view || !view.reportTemplateId) return;
    const c = (document.getElementById("caseId").value || "").trim();
    if (!c) return;
    try {
      await fetch(`/cases/${encodeURIComponent(c)}/report-template`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ templateId: view.reportTemplateId }),
      });
    } catch {}
    const tsel = document.getElementById("rm-reportTemplate");
    if (tsel) tsel.value = view.reportTemplateId;
    const ex = document.getElementById("exportSelect");
    if (ex) {
      ex.value = "report";
      ex.dispatchEvent(new Event("change"));
    }
  }

  // Apply a view's curated layout: its `sections` list = the VISIBLE sections (in order),
  // everything else hidden. We write the SAME localStorage keys the Settings → sections editor
  // uses, so the two stay in sync and the layout survives reloads / re-renders.
  function applyViewLayout(view) {
    if (!view || !Array.isArray(view.sections) || !view.sections.length) return;
    const want = view.sections.filter((id) =>
      SECTION_DEFS.some((d) => d.id === id),
    );
    const wantSet = new Set(want);
    const prev = loadSectionsVis();
    const vis = {};
    SECTION_DEFS.forEach(({ id }) => {
      // A data-gated section (e.g. Memory Next Steps) is never part of a view's curated list —
      // its own evidence gate decides whether it can appear at all — so "absent from the view"
      // must NOT be read as "hide it", which would pin it off even once its evidence lands.
      // Carry the analyst's existing choice through untouched instead.
      const el = document.getElementById(id);
      if (el && el.dataset.gateOpen !== undefined) {
        if (prev[id] !== undefined) vis[id] = prev[id];
        return;
      }
      vis[id] = wantSet.has(id);
    });
    // Order: the view's visible sections first (in its order), then the rest (hidden) in their
    // canonical order so re-enabling one later lands it somewhere sensible.
    const order = [
      ...want,
      ...SECTION_DEFS.map((d) => d.id).filter((id) => !wantSet.has(id)),
    ];
    localStorage.setItem(SECTIONS_VIS_KEY, JSON.stringify(vis));
    localStorage.setItem(SECTIONS_ORDER_KEY, JSON.stringify(order));
    applySectionsVis();
    renderSecChecks(); // keep the Settings checkboxes in sync if the modal is open
  }

  // A view's declared starting sort (#3811): Triage says "Sorted by severity". Applied only on an
  // explicit pick (persist !== false), never when the saved view is restored on load or case
  // switch, so a reload does not overwrite a sort the analyst set by hand with the arrows.
  const VIEW_SORTS = {
    severity: { key: "severity", dir: "desc" },
    time: { key: "date", dir: "asc" },
  };
  function applyViewDefaultSort(view) {
    const sort = view && VIEW_SORTS[view.defaultSort];
    if (sort && typeof setTimelineSort === "function")
      setTimelineSort(sort.key, sort.dir);
  }

  function applyDashboardView(view, opts) {
    opts = opts || {};
    // Applying a layout ends any palette detour (the reveal set in js/dashboard-section-order.js).
    //
    // THIS IS THE SEAM, not applyViewLayout(), because "Custom" applies no layout at all — the call
    // below is skipped when view is null — and two paths reach Custom: the view menu, and
    // applySavedViewForCase() restoring a case whose saved preference is Custom. A reveal left
    // standing across either reads as part of the layout, and across the second it follows the
    // analyst into the NEXT CASE, which is a different investigation.
    //
    // opts.keepReveals is the one exception, for the drag handlers. They pass null to record "this
    // is a Custom layout now" as a side effect of a REORDER, not to apply a layout — and the
    // analyst may be dragging the very panel they just revealed, so making it vanish mid-drag would
    // be worse than the mismatch this clear exists to prevent.
    if (!opts.keepReveals && typeof clearSectionReveals === "function")
      clearSectionReveals();
    DfirState.setActiveView(view);
    if (view) applyViewLayout(view);
    updateDashViewButton();
    renderDashViewMenu();
    if (opts.persist !== false) {
      applyViewDefaultSort(view);
      const k = viewStorageKey();
      // An explicit "Custom" pick is stored as a marker (not removed) so it stays distinct from a
      // case that has never had a view chosen — the latter falls back to the default view below.
      if (k) localStorage.setItem(k, view ? view.id : CUSTOM_VIEW_MARKER);
    }
    if (opts.rerender !== false && DfirState.lastState())
      render(DfirState.lastState());
  }

  // Re-apply the per-case saved view (no persist, no forced re-render — the caller's state fetch
  // renders shortly and picks up the filter; we just set the active view + section visibility now).
  function applySavedViewForCase() {
    const k = viewStorageKey();
    if (!k || !DASHBOARD_VIEWS.length) return;
    const id = localStorage.getItem(k);
    // No key at all = a new case / new install with no preference yet -> default to Now.
    // The CUSTOM_VIEW_MARKER = an explicit "Custom" pick, which stays Custom.
    const view =
      id === null
        ? DASHBOARD_VIEWS.find((v) => v.id === DEFAULT_DASHBOARD_VIEW_ID) ||
          null
        : id === CUSTOM_VIEW_MARKER
          ? null
          : DASHBOARD_VIEWS.find((v) => v.id === id) || null;
    applyDashboardView(view, { persist: false, rerender: false });
  }

  // #3502: a failed read keeps the views the menu already has and says so in the menu, instead of
  // emptying it. The sentence comes from dashboard-load-error.js when it is loaded.
  let dashViewsLoadFail = "";
  function loadDashboardViews() {
    const LE = typeof DfirLoadError !== "undefined" ? DfirLoadError : null;
    return (LE ? LE.read("/dashboard-views") : fetch("/dashboard-views").then((r) => r.json().then((d) => ({ r, d }))))
      .then((res) => {
        const ok = !!(res.r && res.r.ok && res.d && Array.isArray(res.d.views));
        dashViewsLoadFail = ok ? "" : LE ? LE.text("the saved views", res, DASHBOARD_VIEWS.length > 0) : "Could not load the saved views.";
        if (ok) DASHBOARD_VIEWS = res.d.views;
        applySavedViewForCase();
        renderDashViewMenu();
        updateDashViewButton();
      })
      .catch(() => {});
  }

  // The statements the inline block ran at module scope, in order.
  function initViewPresets() {
    {
      const btn = document.getElementById("dashViewBtn");
      const menu = document.getElementById("dashViewMenu");
      if (btn && menu) {
        btn.addEventListener("click", (e) => {
          e.stopPropagation();
          if (menu.style.display !== "none") {
            closeDashViewMenu();
            return;
          }
          renderDashViewMenu();
          menu.style.display = "block";
          keepDashViewMenuOnScreen(menu);
          btn.setAttribute("aria-expanded", "true");
          focusFirstDashViewItem();
        });
        document.addEventListener("click", (e) => {
          if (
            menu.style.display !== "none" &&
            !menu.contains(e.target) &&
            !btn.contains(e.target)
          )
            closeDashViewMenu();
        });
        document.addEventListener("keydown", (e) => {
          if (e.key === "Escape") closeDashViewMenu();
        });
      }
    }
    loadDashboardViews();
  }

  window.viewFilters = viewFilters;
  window.viewMeetsMinSev = viewMeetsMinSev;
  window.viewTopN = viewTopN;
  window.applyDashboardView = applyDashboardView;
  window.applySavedViewForCase = applySavedViewForCase;
  window.loadDashboardViews = loadDashboardViews;
  window.initViewPresets = initViewPresets;
})();
