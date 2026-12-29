// Geographic map (#133) (#415 tier 3).
//
// The Leaflet map is LAZY — tiles load only when the analyst clicks "Show map" — so this owns a
// live map instance and its layers as well as the usual cached response and timer. Five bindings,
// none of which anything outside this feature ever read. (There was a sixth, an initialising flag,
// guarding an async /health read for the tile URL; the tile proxy resolves that server-side now, so
// map creation is synchronous and the flag had nothing left to guard.)
//
// AN IIFE, unlike js/dashboard-tagger.js and js/dashboard-kev.js. Those hold no state, so their
// top-level declarations were harmless. This feature owns state, and a top-level `let` in a
// classic script joins the global LEXICAL environment — reachable by name from every other script
// on the page, which is the hazard js/dashboard-state.js sets out at length. Wrapping it is what
// makes "feature-local" true rather than merely intended.
//
// NOT AN ES MODULE: the inline script calls the published names below by bare name.
(function () {
  // #1713: a debounced reload fires through the page's shared request cap
  // (js/case-load-progress.js), so a burst of them cannot fill the connection pool. Without that
  // module it runs at once, as before — a reload must never be dropped.
  const panelReload = (key, caseId, run) => {
    const clp = window.DfirCaseLoadProgress;
    return clp && typeof clp.runPanelReload === "function"
      ? clp.runPanelReload(key, caseId, run)
      : run();
  };
  // ── Geographic Map (#133) ───────────────────────────────────────────────────────────────
  // Derived server-side (GET /cases/:id/geo-map) from IP IOCs that carry GeoIP coordinates.
  // The Leaflet map is LAZY: tiles load only when the analyst clicks "Show map" (ensureGeoMap).
  const GEO_COLOR = { red: "#ff5c5c", orange: "#ff9f43", yellow: "#ffd93b", gray: "#8a93a3" };
  let geoMapData = null, geoMap = null, geoLayer = null, geoFlowLayer = null, geoMapTimer = null;
  // SAME-ORIGIN, ALWAYS. Leaflet loads tiles as <img>, and the companion serves
  // `img-src 'self' data:` — so a template pointing straight at tile.openstreetmap.org produced
  // exactly what it says on the tin: markers drawn over an empty gray canvas, every tile refused
  // by the browser, and nothing on screen to say why. GET /geo-tiles/:z/:x/:y.png fetches the tile
  // server-side and hands it back from this origin, which is also where DFIR_GEOMAP_TILE_URL is
  // now read: the client no longer needs to know which tile server an operator picked.
  const GEO_TILE_URL = "/geo-tiles/{z}/{x}/{y}.png";

  // #3642: only the newest read paints, and only for the case on screen. A failure is never "No
  // geo-located IPs yet. Enable GeoIP…": the shared line (#geoMapLoadErr, js/dashboard-load-error.js)
  // says so, this case's last good map stays, another case's never does (the #3502 sessions shape),
  // and while nothing could be read the panel says "Not loaded", on a filter redraw too.
  let geoSeq = 0, geoCase = null, geoErrCase = null, geoFailed = false;
  const geoLE = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn]("geoMapLoadErr", ...a);
  const geoRead = (u) =>
    typeof DfirLoadError !== "undefined"
      ? DfirLoadError.read(u)
      : fetch(u).then((r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })), () => ({ r: null, d: null }));
  const geoOnScreen = (caseId) => {
    const shown = document.getElementById("caseId");
    return !shown || shown.value.trim() === caseId;
  };
  // What renderGeoView reads: the markers and the stats line.
  const geoUsable = (d) => !!d && typeof d === "object" && Array.isArray(d.markers) && !!d.stats && typeof d.stats === "object";
  function onGeoReset(c) {
    if (c === null) (geoSeq++, (geoErrCase = null), geoLE("clear"));
  }
  function geoLoadFailed(caseId, res) {
    const hasList = geoCase === caseId;
    if (!hasList) {
      (geoMapData = null), (geoCase = null), (geoFailed = true);
      // Another case's pins must not stay on an open map, nor be found by a focus.
      if (geoLayer) geoLayer.clearLayers();
      if (geoFlowLayer) geoFlowLayer.clearLayers();
      if (geoMap) geoMap._geoByIp = {};
    }
    geoErrCase = caseId;
    geoLE("show", "the geo map", res, { hasList, panel: "geoMap", onRetry: () => loadGeoMap(caseId) });
    renderGeoView();
  }
  function loadGeoMap(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function")
      DfirPanelDefer.onReset(onGeoReset);
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("geoMap", caseId)) return; // #2854 hidden: load on reveal
    const seq = ++geoSeq;
    if (geoErrCase !== caseId) (geoErrCase = null), geoLE("clear"); // another case's line goes now
    geoLE("busy");
    geoRead(`/cases/${caseId}/geo-map`).then((res) => {
      if (seq !== geoSeq || !geoOnScreen(caseId)) return;
      if (!(res.r && res.r.ok && geoUsable(res.d))) return geoLoadFailed(caseId, res);
      (geoCase = caseId), (geoErrCase = null), (geoFailed = false), geoLE("clear");
      geoMapData = res.d;
      renderGeoView();
    }).catch(() => {
      // The read never rejects, so the renderer choked on the answer: say so, keep none of it.
      if (seq === geoSeq && geoOnScreen(caseId)) (geoCase = null), geoLoadFailed(caseId, { r: { ok: true }, d: null });
    });
  }
  function scheduleGeoMapReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(geoMapTimer);
    geoMapTimer = setTimeout(() => panelReload("geoMap", caseId, () => loadGeoMap(caseId)), 800);
  }
  function geoFilteredMarkers() {
    if (!geoMapData) return [];
    const sevOn = new Set([...document.querySelectorAll(".geo-sev-filter:checked")].map(x => x.value));
    const src = document.getElementById("geoSrcFilter").value;
    const from = document.getElementById("geoFrom").value, to = document.getElementById("geoTo").value;
    return geoMapData.markers.filter(m => {
      if (sevOn.size && !sevOn.has(m.severity)) return false;
      if (src && !(m.sources || []).includes(src)) return false;
      if (from && m.lastSeen && m.lastSeen.slice(0, 10) < from) return false;
      if (to && m.firstSeen && m.firstSeen.slice(0, 10) > to) return false;
      return true;
    });
  }
  // Render the stats/controls (and refresh markers if the map is already open).
  function renderGeoView() {
    const statsEl = document.getElementById("geoStats");
    if (!statsEl) return;
    const d = geoMapData;
    if (!d && geoFailed) {
      // Not "Enable GeoIP": nothing could be read. The controls stay as they are.
      statsEl.innerHTML = `<div class="adv-empty" data-safe-style="color:var(--text-muted)">Not loaded — the geo map could not be read.</div>`;
      return;
    }
    if (!d || !d.markers.length) {
      statsEl.innerHTML = `<div class="adv-empty" data-safe-style="color:var(--text-muted)">Turn on GeoIP enrichment in Settings, then enrich your IP IOCs to see them on a map.</div>`;
      document.getElementById("geoControls").style.display = "none";
      // Leave fullscreen before hiding: a wrapper hidden while still carrying the class would come
      // back expanded when the next case does have geo-located IPs.
      geoSetCssFullscreen(false);
      document.getElementById("geoMapWrap").style.display = "none";
      return;
    }
    document.getElementById("geoControls").style.display = "flex";
    document.getElementById("geoMapWrap").style.display = "";
    const srcSel = document.getElementById("geoSrcFilter");
    // Rebuilt on every load (#3652): filling it only once left case A's sources listed in case B.
    const srcs = [...new Set(d.markers.flatMap(m => m.sources || []))].sort();
    const picked = srcs.includes(srcSel.value) ? srcSel.value : "";
    srcSel.innerHTML = `<option value="">all</option>` + srcs.map(s => `<option value="${escAttr(s)}">${esc(s)}</option>`).join("");
    srcSel.value = picked;
    const s = d.stats;
    const countries = (d.countries || []).map(c => `<span class="geo-chip" title="Worst severity: ${escAttr(c.severity || "none")}" data-safe-style="margin-right:10px"><span data-safe-style="display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px;background:${GEO_COLOR[geoSevColor(c.severity)]}"></span>${esc(c.country)} <b>${esc(c.count)}</b></span>`).join("");
    const topIps = geoFilteredMarkers().slice(0, 10).map(m =>
      `<li data-safe-style="cursor:pointer" data-geo-ip="${escAttr(m.ip)}" title="focus on map"><span data-safe-style="display:inline-block;width:9px;height:9px;border-radius:50%;background:${GEO_COLOR[m.color] || GEO_COLOR.gray};margin-right:6px"></span>${esc(m.ip)}${geoIpFlags(m)} <span data-safe-style="color:var(--text-muted)">${esc([m.city, m.country].filter(Boolean).join(", ") || "—")} · ${esc(m.eventCount)} ev</span></li>`).join("");
    statsEl.innerHTML =
      `<div data-safe-style="margin-bottom:4px">${esc(s.resolved)} mapped / ${esc(s.totalIps)} IPs · ${esc(s.external)} external · ${esc(s.internal)} internal · ${esc(s.distinctCountries)} countries · ${esc(s.distinctAsns)} ASNs${s.markerCap ? ` · showing first ${esc(s.markerCap)}` : ""}<span data-safe-style="color:var(--text-muted)"> · dashed = country-level (approx) · long-dashed hollow = client-reported · dotted hollow = referenced in free text (no network record)</span></div>` +
      (countries ? `<div data-safe-style="margin-bottom:4px"><b>Top countries:</b> ${countries}</div>` : "") +
      (topIps ? `<div><b>Top IPs:</b><ul data-safe-style="margin:4px 0;padding-left:18px">${topIps}</ul></div>` : "");
    if (geoMap) renderGeoMarkers();
  }
  // Lazily create the Leaflet map (first tile fetch happens HERE), then run cb.
  function ensureGeoMap(cb) {
    if (geoMap) { if (cb) cb(); return; }
    if (typeof L === "undefined") { alert("Map library not loaded — restart the companion server."); return; }
    document.getElementById("geoMap").style.display = "";
    document.getElementById("geoShowMapBtn").style.display = "none";
    geoMap = L.map("geoMap", { worldCopyJump: true }).setView([20, 0], 2);
    const tiles = L.tileLayer(GEO_TILE_URL, { maxZoom: 18, attribution: "© OpenStreetMap · Leaflet · Geo: ipinfo.io" });
    // A blank basemap is the one failure this panel used to report as success. The proxy answers a
    // dead or misconfigured tile server with a 502, which Leaflet raises as tileerror — say so once
    // rather than leaving the analyst to guess whether the world is empty or the map is broken.
    tiles.on("tileerror", () => geoShowTileMsg("Basemap tiles unavailable — the companion could not reach the tile server. The markers below are still accurate. Point Settings → Tile server URL at an internal tile server if this machine has no internet."));
    // ONCE, not on. One tile arriving proves the server is reachable, which is all the notice was
    // ever claiming. Clearing on EVERY tileload would let a half-broken server flap the warning on
    // and off as errors and successes interleave.
    tiles.once("tileload", () => geoShowTileMsg(""));
    tiles.addTo(geoMap);
    geoLayer = L.layerGroup().addTo(geoMap);
    geoFlowLayer = L.layerGroup().addTo(geoMap);
    renderGeoMarkers();
    geoBindFullscreenEvents();
    geoSyncFullscreenBtn();
    if (cb) cb();
  }
  // One-line notice over the map. Empty text hides it; the first successful tile clears it, so a
  // slow server that eventually answers does not leave a stale warning on screen.
  function geoShowTileMsg(text) {
    const el = document.getElementById("geoTileMsg");
    if (!el) return;
    if (!text) { el.hidden = true; el.textContent = ""; return; }
    if (el.textContent === text) return;
    el.textContent = text;
    el.hidden = false;
  }
  // The flags that follow an IP wherever this panel names one — the popup and the Top IPs list —
  // so a marked marker never looks identical to an unmarked one on either surface. Same wording as
  // the markdown report's geographic table. `clientReported` is the server's boolean for
  // `IOC.provenance === "client-reported"` (#1266): a sender-controlled address, not a sighting.
  // `mentioned` is the same for `provenance === "mentioned"` (#1461): an address read out of a
  // command line or a script — the host was told about it; no network record says it went there.
  function geoIpFlags(m) {
    return `${m.falsePositive ? " (false positive)" : ""}${m.clientReported ? " (client-reported)" : ""}${m.mentioned ? " (referenced in free text; no network record)" : ""}`;
  }
  // Pure: the popup body for one marker, kept apart from Leaflet so it can be asserted on.
  function geoPopupHtml(m) {
    const verdict = m.verdict && m.verdict !== "unknown" ? ` · ${esc(m.verdict)}` : "";
    const approxNote = m.approximate ? " · <em>country-level (approx)</em>" : "";
    return `<b>${esc(m.ip)}</b>${geoIpFlags(m)}<br>${esc([m.city, m.country].filter(Boolean).join(", ") || "unknown location")}${approxNote}<br>${esc(m.asn || "")}<br>${esc(m.severity)}${verdict} · ${esc(m.eventCount)} event${m.eventCount === 1 ? "" : "s"}`;
  }
  function renderGeoMarkers() {
    if (!geoMap || !geoMapData) return;
    geoLayer.clearLayers(); geoFlowLayer.clearLayers();
    const markers = geoFilteredMarkers();
    const bounds = [], byIp = {};
    for (const m of markers) {
      const opts = { radius: 7, color: "#0d1117", weight: 1, fillColor: GEO_COLOR[m.color] || GEO_COLOR.gray, fillOpacity: m.approximate ? 0.45 : 0.85 };
      if (m.approximate) opts.dashArray = "2,3";
      // #1326: a pin placed from a sender-controlled header is hollow and long-dashed, so it never
      // reads as a sensor-observed peer at a glance — the same de-emphasis approximate gets.
      if (m.clientReported) { opts.dashArray = "6,3"; opts.fillOpacity = 0.3; }
      // #1461: a pin the host was only TOLD about is dotted and hollow — never a sighted peer.
      if (m.mentioned) { opts.dashArray = "1,3"; opts.fillOpacity = 0.3; }
      const cm = L.circleMarker([m.lat, m.lon], opts);
      cm.bindPopup(geoPopupHtml(m));
      cm.addTo(geoLayer);
      bounds.push([m.lat, m.lon]);
      byIp[m.ip.toLowerCase()] = cm;
    }
    geoMap._geoByIp = byIp;
    if (document.getElementById("geoFlows").checked) {
      const onIps = new Set(markers.map(m => m.ip.toLowerCase()));
      for (const f of (geoMapData.flows || [])) {
        if (!onIps.has(f.srcIp.toLowerCase()) || !onIps.has(f.dstIp.toLowerCase())) continue;
        const col = f.direction === "incoming" ? "#ff5c5c" : f.direction === "outgoing" ? "#6aa9ff" : "#b083f0";
        L.polyline([[f.srcLat, f.srcLon], [f.dstLat, f.dstLon]], { color: col, weight: 1.5, opacity: 0.6 }).addTo(geoFlowLayer);
      }
    }
    if (bounds.length) geoMap.fitBounds(bounds, { padding: [30, 30], maxZoom: 6 });
  }
  // Open the panel, ensure the map exists, then zoom to + open the popup for an IP.
  function geoFocusIp(ip) {
    const sec = document.getElementById("sec-geomap");
    if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
    ensureGeoMap(() => {
      const cm = geoMap._geoByIp && geoMap._geoByIp[(ip || "").toLowerCase()];
      if (cm) { geoMap.setView(cm.getLatLng(), 6); cm.openPopup(); }
    });
  }
  // ── Fullscreen (#133) ─────────────────────────────────────────────────────────────────────
  // A 440px strip is enough to see that markers exist and not enough to read a continent. Two
  // implementations of one state: the native Fullscreen API where the browser grants it, and a
  // fixed-position class where it does not (an embedded webview, or a request the browser refuses
  // because it did not trust the gesture). geoFullscreenActive() is the single question both
  // answer, so nothing downstream has to know which path is in use.
  function geoFullscreenEl() { return document.getElementById("geoMapWrap"); }
  function geoFullscreenActive() {
    const wrap = geoFullscreenEl();
    return !!wrap && (document.fullscreenElement === wrap || wrap.classList.contains("geo-fullscreen"));
  }
  // Label, pressed state, and — the part that matters — Leaflet's cached container size. Leaflet
  // measures the container once and reuses it; without invalidateSize a fullscreen map keeps
  // drawing 440px of tiles into a 1080px box and leaves the rest gray. Deferred a frame because
  // the class/native switch has not been laid out yet at the moment this runs.
  function geoSyncFullscreenBtn() {
    const btn = document.getElementById("geoFullscreenBtn");
    const on = geoFullscreenActive();
    if (btn) {
      btn.hidden = !geoMap;
      btn.textContent = on ? "⤡ Exit fullscreen" : "⤢ Fullscreen";
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.title = on ? "Return the map to the panel (Esc)" : "Fill the screen with the map (Esc to leave)";
    }
    if (geoMap) setTimeout(() => { if (geoMap) geoMap.invalidateSize(); }, 0);
  }
  function geoSetCssFullscreen(on) {
    const wrap = geoFullscreenEl();
    if (!wrap) return;
    wrap.classList.toggle("geo-fullscreen", on);
    geoSyncFullscreenBtn();
  }
  function geoToggleFullscreen() {
    const wrap = geoFullscreenEl();
    if (!wrap) return;
    ensureGeoMap(() => {
      if (geoFullscreenActive()) { geoExitFullscreen(); return; }
      if (typeof wrap.requestFullscreen === "function") {
        const request = wrap.requestFullscreen();
        // Rejected (no user-gesture credit, a policy that forbids it) — fall back rather than
        // leaving the analyst with a button that does nothing.
        if (request && typeof request.catch === "function") request.catch(() => geoSetCssFullscreen(true));
        return;
      }
      geoSetCssFullscreen(true);
    });
  }
  function geoExitFullscreen() {
    const wrap = geoFullscreenEl();
    if (document.fullscreenElement === wrap && typeof document.exitFullscreen === "function") {
      const done = document.exitFullscreen();
      if (done && typeof done.catch === "function") done.catch(() => {});
      return;
    }
    geoSetCssFullscreen(false);
  }
  // The native path reports its own exit (Esc, F11, the browser's own chrome); the CSS fallback has
  // no such event, so Escape is wired by hand. Scoped by the class test: with the map not expanded
  // this listener does nothing, so it cannot swallow Escape from any other panel.
  //
  // CALLED FROM ensureGeoMap, NOT AT LOAD. These are <head> scripts — a listener bound at module
  // scope runs before the markup exists, and this module has no initializer for the page to call
  // because it never needed one. It still does not: the only state these listeners describe is a
  // map that ensureGeoMap has just built, and ensureGeoMap returns early once it has, so the
  // binding happens exactly once.
  function geoBindFullscreenEvents() {
    document.addEventListener("fullscreenchange", geoSyncFullscreenBtn);
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      const wrap = geoFullscreenEl();
      if (wrap && wrap.classList.contains("geo-fullscreen")) geoSetCssFullscreen(false);
    });
  }

  function geoDownloadCsv() {
    const caseId = document.getElementById("caseId").value.trim();
    if (caseId) window.location = `/cases/${encodeURIComponent(caseId)}/geo-map.csv`;
  }

  // The names the inline script calls by bare name. Everything else — this feature's state
  // included — stays inside the closure, which is the point of moving it.
  window.loadGeoMap = loadGeoMap;
  window.scheduleGeoMapReload = scheduleGeoMapReload;
  window.renderGeoView = renderGeoView;
  window.ensureGeoMap = ensureGeoMap;
  window.renderGeoMarkers = renderGeoMarkers;
  window.geoIpFlags = geoIpFlags;
  window.geoPopupHtml = geoPopupHtml;
  window.geoFocusIp = geoFocusIp;
  window.geoDownloadCsv = geoDownloadCsv;
  window.geoToggleFullscreen = geoToggleFullscreen;
})();
