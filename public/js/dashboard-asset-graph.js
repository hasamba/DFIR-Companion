// Asset↔IoC graph (compromised assets) — extracted from dashboard.html (issue #415, tier 3).
//
// Split out of the Login Graph banner in the previous commit: the two graph features shared one,
// and this half is what the "Compromised assets" section above calls.
//
// assetGV, the one escape, was read by the #sec-assets expand handler in the page's wiring block —
// a relayout for a graph drawn into a collapsed, zero-size container. Its own control, so it is
// the initializer.
//
// The .asset-type-toggle handlers were left behind on the first pass, on the reading that they
// mutate the "Compromised assets" section's state. Wrong: assetTypesEnabled is the layer filter
// THIS graph renders through, read in two places here and nowhere else. The handler and the Set
// have come home together, which is the point — a control and the state it touches belong in one
// place, and splitting them is what left this feature reading a page global for two commits.
(function () {
  "use strict";
  // #1713: a debounced reload fires through the page's shared request cap
  // (js/case-load-progress.js), so a burst of them cannot fill the connection pool. Without that
  // module it runs at once, as before — a reload must never be dropped.
  const panelReload = (key, caseId, run) => {
    const clp = window.DfirCaseLoadProgress;
    return clp && typeof clp.runPanelReload === "function"
      ? clp.runPanelReload(key, caseId, run)
      : run();
  };

  // Moved here from dashboard.html (#415). The graph's own payload, its overrides, the two loaders
  // that fill them and the debounce that drives both. The page held all of it while this module did
  // every read — the fifth time in this PR an extraction stopped at the code and left the state.
  // --- Compromised assets + asset↔IoC graph -------------------------------------
  let assetGraphData = null; // { assets, iocs, edges }
  let assetGraphLoadSeq = 0; // generation token: only the latest load may mutate cached state
  let assetOverridesData = null; // { renames, added, removed, addedLinks, removedLinks }
  let assetGraphTimer = null;
  // #2900: whose data the graph and the overrides hold, so a switch never shows another case's.
  let assetGraphCase = null;
  let assetOverridesCase = null;
  let assetPlaceholder = false; // the "loading" line stands where the graph was
  const ASSET_LOADING = "Loading this case's data…";
  function assetOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  function paintAssetPlaceholder(text) {
    const el = document.getElementById("assetGraph");
    if (el) el.innerHTML = `<div data-safe-style='padding:16px;color:var(--text-muted)'>${esc(text)}</div>`;
  }
  // #3634: a failed read is not an empty case. The error line (#assetGraphLoadErr, the shared
  // js/dashboard-load-error.js line with Retry) says the read failed; while no graph could be read,
  // the graph area says "Not loaded" — never "No assets yet", even on a redraw (a layer toggle).
  const ASSET_ERR = "assetGraphLoadErr";
  const ASSET_NOT_LOADED = "Not loaded — the asset graph could not be read.";
  let assetLoadFailed = false;
  const assetLE = () => (typeof DfirLoadError === "undefined" ? null : DfirLoadError);
  function clearAssetLoadError() {
    assetLoadFailed = false;
    if (assetLE()) assetLE().clear(ASSET_ERR);
  }
  // { r, d } like DfirLoadError.read: r null when the server did not answer, d null when not JSON.
  function readAssetGraph(url) {
    if (assetLE()) return assetLE().read(url);
    return fetch(url).then(
      (r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })),
      () => ({ r: null, d: null }),
    );
  }
  // Only a graph the renderer can draw replaces what is on screen.
  function assetGraphUsable(res) {
    const g = res && res.r && res.r.ok ? res.d : null;
    return !!g && typeof g === "object" && Array.isArray(g.assets) && Array.isArray(g.edges) &&
      (g.iocs === undefined || Array.isArray(g.iocs));
  }
  function showAssetLoadError(caseId, res) {
    const le = assetLE();
    if (le) le.show(ASSET_ERR, "the asset graph", res, {
      hasList: !!assetGraphData,
      onRetry: () => { if (assetOnScreen(caseId)) loadAssetGraph(caseId); },
    });
  }
  // A cancelled case load leaves nothing loading: the placeholder must not go on saying it is
  // (an aborted request never reaches this module's handlers — runPanelLoaders keeps it pending).
  function onAssetReset(caseId) {
    if (caseId === null) clearAssetLoadError();
    if (caseId !== null || !assetPlaceholder) return;
    const stopped = typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.stoppedText;
    paintAssetPlaceholder(stopped || "Not loaded — the case load was stopped.");
  }
  // At a switch, A's graph, its list and A's overrides go at once; the toolbar stays.
  function clearAssetGraphFor(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function")
      DfirPanelDefer.onReset(onAssetReset);
    if (assetOverridesCase !== caseId) assetOverridesData = null;
    // #3634: A's load error is not B's — the line goes, and A's "Not loaded" becomes "Loading".
    const leftFailure = assetGraphCase !== caseId && assetLoadFailed;
    if (assetGraphCase !== caseId) clearAssetLoadError();
    if (!leftFailure && !assetPlaceholder && (!assetGraphData || assetGraphCase === caseId)) return;
    assetGraphData = null;
    if (assetGV) assetGV.destroy();
    assetPlaceholder = true;
    paintAssetPlaceholder(ASSET_LOADING);
    renderAssetList();
    const countEl = document.getElementById("assetIocCount");
    if (countEl) countEl.textContent = "";
  }
  // The active time-window query string for the graph reads (#83). Mirrors the global timeline
  // brush (filterFrom/filterTo) so the asset/evidence graphs scope to the same range as the
  // swimlane brush, search-bar dates and applied dwell-windows. Empty when no time filter is set.
  function loadAssetGraph(caseId) {
    if (!assetOnScreen(caseId)) return; // #2900: a late caller (an A edit's callback) must not clear B
    clearAssetGraphFor(caseId);
    assetGraphCase = caseId;
    const gv = assetEnsureGV();
    if (gv) gv.loadView(); // restore this case's persisted view state (layout/dim/edge-style/positions)
    // A generation token, bumped per load, guards cached state against out-of-order responses:
    // when the user switches cases fast, an older request's late response (success OR failure)
    // must not overwrite or erase the newer case's graph. Only the latest load may mutate state.
    const seq = ++assetGraphLoadSeq;
    if (assetLE()) assetLE().busy(ASSET_ERR); // a Retry on screen cannot stack another load
    // A non-2xx error body must never be cached as graph data (which hasAssetGraph() and
    // renderAssetGraph() both trust). Every failure — an HTTP error, a network-level rejection (the
    // companion restarting mid-case-switch), a malformed body — reaches ONE branch. For the LATEST
    // load on the case on screen it says the read failed (#3634): a same-case refresh keeps this
    // case's last good graph (clearAssetGraphFor already dropped any other case's at the switch), a
    // first load paints "Not loaded", so a failed switch cannot leave the previous case's assets on
    // screen either.
    readAssetGraph(`/cases/${caseId}/asset-graph${DfirTimelineView.timeQuery()}`)
      .then((res) => {
        if (seq !== assetGraphLoadSeq) return; // superseded by a newer load — ignore entirely
        // #2900: the case the analyst left (or a cancel) — clear rather than paint it.
        if (!assetOnScreen(caseId)) {
          assetGraphData = null;
          renderAssetGraph();
          return;
        }
        if (!assetGraphUsable(res)) {
          assetLoadFailed = !assetGraphData;
          showAssetLoadError(caseId, res);
          renderAssetGraph();
          return;
        }
        clearAssetLoadError();
        assetGraphData = res.d;
        renderAssetGraph();
      })
      .catch(() => {
        // The read never rejects, so this is a graph the renderer choked on: an unexpected answer,
        // never a half-drawn graph or another case's (a stale load stays ignored).
        if (seq !== assetGraphLoadSeq || !assetOnScreen(caseId)) return;
        assetGraphData = null;
        assetLoadFailed = true;
        showAssetLoadError(caseId, { r: { ok: true }, d: null });
        renderAssetGraph();
      });
  }
  let assetOverridesSeq = 0;
  function loadAssetOverrides(caseId) {
    if (!assetOnScreen(caseId)) return; // #2900: a late caller for a case the analyst has left
    if (assetOverridesCase !== caseId) assetOverridesData = null; // #2900: never A's merges on B
    assetOverridesCase = caseId;
    const seq = ++assetOverridesSeq;
    fetch(`/cases/${caseId}/asset-overrides`)
      .then((r) => (r.ok ? r.json() : null))
      .then((ov) => {
        if (seq !== assetOverridesSeq || !assetOnScreen(caseId)) return; // #2900 newest load, case on screen
        assetOverridesData = ov;
        renderAssetList();
        // js/dashboard-facet-filters.js's hostFacets() reads assetOverrideMerges() to collapse a
        // merged host's near-duplicate spellings into one Hosts-filter entry — but that grouping is
        // only rebuilt when the timeline itself repaints. Without this, a merge made in the
        // duplicate-hosts panel (or one already saved when the case loads, if this fetch lands
        // after the timeline's own render) leaves the Hosts menu and filter stale until some
        // unrelated action re-renders the timeline. If the timeline hasn't rendered yet this is a
        // no-op — its own first render already reads the now-current overrides.
        if (typeof renderTimelineSoon === "function") renderTimelineSoon();
        else if (DfirState.lastFt() && typeof renderTimelineEvents === "function") {
          renderTimelineEvents(DfirState.lastFt());
        }
      })
      .catch(() => {});
  }
  // State changes (imports / synthesis) re-derive the graph — debounced.
  function scheduleAssetGraphReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(assetGraphTimer);
    assetGraphTimer = setTimeout(() => panelReload("assetGraph", caseId, () => loadAssetGraph(caseId)), 800);
  }

  // The layer filter this graph renders through.
  const assetTypesEnabled = new Set(["host", "account", "service"]);
  // Which IoC nodes the graph draws. A case holds thousands of IoCs and every one linked to a host
  // became a node, so the graph was a solid blob. Flagged-only is the default, like the IOC panel's
  // "Signal only": the IoCs the threat-intel engines called malicious or suspicious.
  const assetIocView = { show: true, flaggedOnly: true };

  // Pure: the IoCs the graph draws, given the visible assets and the IoC choice.
  // `visible` is the nodes' filter; `total` counts every IoC linked to a visible asset.
  function assetVisibleIocs(iocs, assetIds, view) {
    const linked = (iocs || []).filter((i) => i.assetIds.some((id) => assetIds.has(id)));
    const flagged = (i) => i.verdict === "malicious" || i.verdict === "suspicious";
    const visible = !view.show ? [] : view.flaggedOnly ? linked.filter(flagged) : linked;
    return { visible, total: linked.length };
  }

  // "Known compromised assets" — with rename/remove controls when overrides are available.
  function renderAssetList() {
    const el = document.getElementById("assetList");
    if (!assetGraphData) {
      el.textContent = "—";
      return;
    }
    const comp = assetGraphData.assets.filter(
      (a) =>
        a.compromised &&
        (a.type === "host" || a.type === "account") &&
        assetTypesEnabled.has(a.type),
    );
    const editBtns = (a) =>
      `<button class="asset-rename-btn" data-assetid="${escAttr(a.id)}" data-name="${escAttr(a.name)}" title="Rename asset" type="button" data-safe-style="background:none;border:none;cursor:pointer;padding:1px 2px;color:var(--text-faint);font-size:10px">✏</button>` +
      `<button class="asset-merge-btn" data-assetid="${escAttr(a.id)}" data-name="${escAttr(a.name)}" data-assettype="${escAttr(a.type)}" title="Merge into another asset (duplicate entity)" type="button" data-safe-style="background:none;border:none;cursor:pointer;padding:1px 2px;color:var(--text-faint);font-size:10px">⇄</button>` +
      `<button class="asset-del-btn" data-assetid="${escAttr(a.id)}" title="Suppress asset from graph" type="button" data-safe-style="background:none;border:none;cursor:pointer;padding:1px 2px;color:var(--text-faint);font-size:10px">×</button>`;
    const chip = (a) =>
      `<span class="asset-chip" data-safe-style="padding-right:2px">${esc(a.name)}${editBtns(a)}</span>`;
    const group = (label, assets) =>
      assets.length
        ? `<div data-safe-style="margin-bottom:8px"><div class="asset-subhead" data-safe-style="margin:0 0 4px">${label}</div>${assets.map(chip).join(" ")}</div>`
        : "";
    let html = "";
    if (!comp.length)
      html =
        "<em data-safe-style='color:var(--text-muted)'>No compromised hosts or users identified.</em>";
    else
      html =
        group(
          "Hosts",
          comp.filter((a) => a.type === "host"),
        ) +
        group(
          "Users",
          comp.filter((a) => a.type === "account"),
        );
    // Manual additions (not necessarily compromised — show them so analysts can confirm/remove).
    const manual = (assetGraphData.assets || []).filter((a) =>
      a.id.startsWith("manual:"),
    );
    if (manual.length) html += group("Manual additions", manual);
    // Merged (duplicate) assets (#82) — shown with what they were folded into, click ↺ to unmerge.
    if (
      assetOverridesData &&
      Object.keys(assetOverridesData.merges || {}).length
    ) {
      html +=
        `<div data-safe-style="margin-top:8px"><div class="asset-subhead" data-safe-style="margin:0 0 4px">Merged (click ↺ to un-merge)</div>` +
        Object.entries(assetOverridesData.merges)
          .map(
            ([fromId, intoId]) =>
              `<span class="asset-chip" data-safe-style="opacity:0.5">${esc(fromId)} → ${esc(intoId)}` +
              ` <button class="asset-unmerge-btn" data-assetid="${escAttr(fromId)}" title="Un-merge asset" type="button" data-safe-style="background:none;border:none;cursor:pointer;padding:1px 2px;color:var(--text-faint);font-size:10px">↺</button></span>`,
          )
          .join(" ") +
        `</div>`;
    }
    // Suppressed assets (from overrides) — shown for easy restoration.
    if (assetOverridesData && (assetOverridesData.removed || []).length) {
      html +=
        `<div data-safe-style="margin-top:8px"><div class="asset-subhead" data-safe-style="margin:0 0 4px">Suppressed (click ↺ to restore)</div>` +
        assetOverridesData.removed
          .map(
            (id) =>
              `<span class="asset-chip" data-safe-style="opacity:0.5">${esc(id)}` +
              ` <button class="asset-restore-btn" data-assetid="${escAttr(id)}" title="Restore asset" type="button" data-safe-style="background:none;border:none;cursor:pointer;padding:1px 2px;color:var(--text-faint);font-size:10px">↺</button></span>`,
          )
          .join(" ") +
        `</div>`;
    }
    el.innerHTML = html;
  }

  let assetGV = null;

  function assetBuildElements(view) {
    const assets = assetGraphData.assets.filter((a) =>
      assetTypesEnabled.has(a.type),
    );
    const assetIds = new Set(assets.map((a) => a.id));
    const iocs = assetVisibleIocs(assetGraphData.iocs, assetIds, assetIocView).visible;
    const iocIds = new Set(iocs.map((i) => i.id));
    const edges = assetGraphData.edges.filter(
      (e) => assetIds.has(e.asset) && iocIds.has(e.ioc),
    );
    const iocColor = (v) =>
      v === "malicious"
        ? "#ff5c5c"
        : v === "suspicious"
          ? "#ff9f43"
          : "#6aa9ff";
    const els = [];
    for (const a of assets) {
      els.push({
        data: {
          id: a.id,
          name: truncate(a.name, 40),
          full: a.name,
          kind: "asset",
          glyph: glyphDataUri(
            assetIcon(a.type, 11, 11, a.compromised ? "#ff5c5c" : "#6aa9ff"),
          ),
        },
      });
    }
    for (const i of iocs) {
      // #1461: an IoC read out of free text is a reference the asset was told about, not a peer it
      // reached — the detail panel says so in the report's words.
      const ref = i.mentioned ? " — referenced in free text; no network record" : "";
      els.push({
        data: {
          id: i.id,
          name: truncate(i.value, 40),
          full: `${i.value} (${i.type})${ref}`,
          kind: "ioc",
          glyph: glyphDataUri(
            `<circle cx="11" cy="11" r="6" fill="${iocColor(i.verdict)}" stroke="#0f1115" stroke-width="1.5"/>`,
          ),
        },
      });
    }
    for (const e of edges)
      els.push({
        data: { id: `ae:${e.asset}|${e.ioc}`, source: e.asset, target: e.ioc },
        classes: e.referenced ? "referenced" : "", // #1461: dashed, see ASSET_STYLE
      });
    return els;
  }

  const ASSET_STYLE = [
    {
      selector: "node",
      style: {
        "background-image": "data(glyph)",
        "background-color": "#0f1115",
        "background-opacity": 0,
        "background-fit": "none",
        "background-clip": "none",
        width: 26,
        height: 26,
        label: "data(name)",
        color: "#cbd3df",
        "font-size": "10px",
        "text-valign": "bottom",
        "text-halign": "center",
        "text-margin-y": 3,
      },
    },
    {
      selector: "edge",
      style: {
        width: 1,
        "line-color": "#3a4456",
        "curve-style": "bezier",
        "target-arrow-shape": "none",
      },
    },
    // #1461: a referenced edge (the IoC came from a command line) never looks like a connection.
    { selector: "edge.referenced", style: { "line-style": "dashed", "line-dash-pattern": [3, 3] } },
    { selector: ".gv-dim", style: { opacity: 0.1 } },
  ];

  function assetShowNodePanel(node) {
    const p = document.getElementById("assetSidePanel");
    p.replaceChildren();
    const title = lgEl("div");
    title.append(
      lgEl("b", null, node.data("full")),
      lgEl("span", "ev-sub", " " + node.data("kind")),
    );
    const close = lgEl("button", "lg-close", "✕ Close");
    close.type = "button";
    close.onclick = () => {
      p.style.display = "none";
      if (assetGV) assetGV.dimExcept(null);
    };
    p.append(title, close);
    p.style.display = "block";
  }

  function assetEnsureGV() {
    if (assetGV) return assetGV;
    if (!window.DfirGraphView) return null;
    assetGV = window.DfirGraphView.createGraphView({
      graphId: "assets",
      container: document.getElementById("assetGraph"),
      wrap: document.getElementById("assetGraphWrap"),
      caseIdEl: document.getElementById("caseId"),
      exportName: "asset-graph.png",
      defaults: { layout: "spread", edgeStyle: "bezier", dim: 85 },
      style: ASSET_STYLE,
      buildElements: assetBuildElements,
      onNodeTap: (node) => assetShowNodePanel(node),
      onBackgroundTap: () => {
        document.getElementById("assetSidePanel").style.display = "none";
      },
      onRefresh: () => {
        const cId = document.getElementById("caseId").value.trim();
        if (cId) loadAssetGraph(cId);
      },
      controls: {
        layoutRadios: document.querySelectorAll(
          'input[name="assetLayoutRadio"]',
        ),
        edgeStyleRadios: document.querySelectorAll(
          'input[name="assetEdgeStyle"]',
        ),
        dimSlider: document.getElementById("assetDim"),
        filterInput: document.getElementById("assetFilter"),
        fitBtn: document.getElementById("assetFit"),
        fullscreenBtn: document.getElementById("assetFullscreenBtn"),
        exportBtn: document.getElementById("assetExport"),
        refreshBtn: document.getElementById("assetRefresh"),
        optionsBtn: document.getElementById("assetOptions"),
        optionsPanel: document.getElementById("assetOptionsPanel"),
        toggles: [], // asset-type toggles are wired separately below (they mutate a Set, not a view flag)
      },
    });
    return assetGV;
  }

  function renderAssetGraph() {
    assetPlaceholder = false;
    renderAssetList();
    const el = document.getElementById("assetGraph");
    if (!assetGraphData && assetLoadFailed) {
      el.innerHTML = `<div data-safe-style='padding:16px;color:var(--text-muted)'>${esc(ASSET_NOT_LOADED)}</div>`;
      if (assetGV) assetGV.destroy();
      return;
    }
    if (!assetGraphData || !assetGraphData.assets.length) {
      el.innerHTML =
        "<div data-safe-style='padding:16px;color:var(--text-muted)'>No assets yet — import evidence (THOR / CSV / SIEM-EDR JSON) or run Synthesize. Hosts come from each event's affected asset.</div>";
      if (assetGV) assetGV.destroy();
      return;
    }
    const assets = assetGraphData.assets.filter((a) =>
      assetTypesEnabled.has(a.type),
    );
    if (!assets.length) {
      el.innerHTML =
        "<div data-safe-style='padding:16px;color:var(--text-muted)'>No assets of the selected type(s).</div>";
      if (assetGV) assetGV.destroy();
      return;
    }
    const gv = assetEnsureGV();
    if (!gv) {
      el.textContent =
        "Graph library not loaded — restart the companion server.";
      return;
    }
    const shown = assetVisibleIocs(
      assetGraphData.iocs,
      new Set(assets.map((a) => a.id)),
      assetIocView,
    );
    const countEl = document.getElementById("assetIocCount");
    if (countEl)
      countEl.textContent = assetIocView.show
        ? `showing ${shown.visible.length} of ${shown.total} IOCs`
        : `${shown.total} IOCs hidden`;
    // With no drawing up, the container holds only a text line ("Loading…", "Not loaded…", "No
    // assets yet…"); the graph library draws beside it rather than replacing it, so clear it first.
    if (!gv.cy) el.innerHTML = "";
    gv.render();
  }

  // Evidence Chain graph lives in public/js/dashboard-evidence-graph.js.

  function initAssetGraph() {
    // Asset-type toggles mutate the enabled Set, then rebuild through the module.
    document.querySelectorAll(".asset-type-toggle").forEach((cb) =>
      cb.addEventListener("change", () => {
        if (cb.checked) assetTypesEnabled.add(cb.value);
        else assetTypesEnabled.delete(cb.value);
        renderAssetGraph();
      }),
    );

    // IoC toggles: show or hide every IoC node, and narrow the shown ones to the flagged.
    const showIocs = document.getElementById("assetShowIocs");
    const flaggedIocs = document.getElementById("assetFlaggedIocs");
    if (showIocs)
      showIocs.addEventListener("change", () => {
        assetIocView.show = showIocs.checked;
        if (flaggedIocs) flaggedIocs.disabled = !showIocs.checked;
        renderAssetGraph();
      });
    if (flaggedIocs)
      flaggedIocs.addEventListener("change", () => {
        assetIocView.flaggedOnly = flaggedIocs.checked;
        renderAssetGraph();
      });

    // Paint the legend glyph into each Show-toggle (doubles as the graph's icon key). This ran at
    // MODULE scope in the inline script, where the markup already existed. In a <head> module it
    // would match nothing and the legend would come up blank, with no error — the same trap the
    // evidence graph's evTypesEnabled seeding hit in extraction 80. I skipped the split on the body
    // range again; the lifecycle gate caught it again.
    document.querySelectorAll(".legend-slot").forEach((s) => {
      s.innerHTML = legendIcon(s.dataset.ltype);
    });
    // Deferred render when the collapsed section expands.
    document.querySelector("#sec-assets h2").addEventListener("click", () => {
      setTimeout(() => {
        if (assetGV) assetGV.onExpand();
      }, 0);
    });
  }

  // The refresh fan-out's question: is there a graph to reload?
  function hasAssetGraph() {
    return !!assetGraphData;
  }
  // js/dashboard-asset-overrides.js reads the asset list to match rename candidates against.
  function assetGraphAssets() {
    return (assetGraphData && assetGraphData.assets) || [];
  }
  // js/dashboard-facet-filters.js reads the merge map to collapse a merged host's near-duplicate
  // spellings (e.g. "HOST" / "HOST.domain") into one Hosts-filter entry.
  function assetOverrideMerges() {
    return (assetOverridesData && assetOverridesData.merges) || {};
  }

  window.hasAssetGraph = hasAssetGraph;
  window.assetGraphAssets = assetGraphAssets;
  window.assetVisibleIocs = assetVisibleIocs;
  window.assetOverrideMerges = assetOverrideMerges;
  window.loadAssetGraph = loadAssetGraph;
  window.loadAssetOverrides = loadAssetOverrides;
  window.scheduleAssetGraphReload = scheduleAssetGraphReload;
  window.initAssetGraph = initAssetGraph;
  window.assetEnsureGV = assetEnsureGV;
  window.renderAssetGraph = renderAssetGraph;
  window.renderAssetList = renderAssetList;
})();
