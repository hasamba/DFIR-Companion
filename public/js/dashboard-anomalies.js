// Per-asset event-rate spikes (#12) (#415 tier 3).
//
// A derived panel: the server computes the spikes, this draws them and offers the one-click
// false-positive cascade. Its two state cells are a cached response and a debounce timer.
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
  // ── Timeline Anomalies (#175) ─────────────────────────────────────────────────────────
  // Per-asset event-rate spikes: assets whose count in a time bucket exceeds spikeFactor × the
  // per-bucket median across all assets. Derived server-side (GET /cases/:id/anomalies) from the
  // in-scope timeline; re-derived (debounced) on each state change, like the phases/gaps panels.
  // Clicking an asset row scrolls the forensic-timeline filter to that asset's events.
  let anomaliesData = null;
  let anomaliesTimer = null;
  // #3642: an {error} body is never the data (it drew "bucket undefined min"). Only the newest read
  // paints, only for the case on screen; a failure says so in the shared line (#anomaliesLoadErr,
  // js/dashboard-load-error.js), keeps this case's last good spikes and never another case's.
  let anomaliesSeq = 0, anomaliesCase = null, anomaliesErrCase = null;
  const anLE = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn]("anomaliesLoadErr", ...a);
  const anRead = (u) =>
    typeof DfirLoadError !== "undefined"
      ? DfirLoadError.read(u)
      : fetch(u).then((r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })), () => ({ r: null, d: null }));
  function onAnomaliesReset(c) {
    if (c === null) (anomaliesSeq++, (anomaliesErrCase = null), anLE("clear"));
  }
  function anomaliesFailed(caseId, res) {
    const hasList = anomaliesCase === caseId;
    if (!hasList) {
      (anomaliesData = null), (anomaliesCase = null);
      const el = document.getElementById("anomalies");
      if (el) el.innerHTML = "";
    }
    anomaliesErrCase = caseId;
    anLE("show", "the timeline anomalies", res, { hasList, panel: "anomalies", onRetry: () => loadAnomalies(caseId) });
  }
  function loadAnomalies(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function")
      DfirPanelDefer.onReset(onAnomaliesReset);
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("anomalies", caseId)) return; // #2854 hidden: load on reveal
    const seq = ++anomaliesSeq;
    if (anomaliesErrCase !== caseId) (anomaliesErrCase = null), anLE("clear"); // another case's line goes now
    anLE("busy");
    anRead(`/cases/${caseId}/anomalies`).then(res => {
      const shown = document.getElementById("caseId");
      if (seq !== anomaliesSeq || (shown && shown.value.trim() !== caseId)) return;
      const d = res.d;
      if (!(res.r && res.r.ok && d && typeof d === "object" && Array.isArray(d.anomalies))) return anomaliesFailed(caseId, res);
      (anomaliesCase = caseId), (anomaliesErrCase = null), anLE("clear");
      anomaliesData = d;
      renderAnomalies();
    }).catch(() => {});
  }
  function scheduleAnomaliesReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(anomaliesTimer);
    anomaliesTimer = setTimeout(() => panelReload("anomalies", caseId, () => loadAnomalies(caseId)), 800);
  }
  function renderAnomalies() {
    const el = document.getElementById("anomalies");
    if (!el) return;
    const d = anomaliesData;
    if (!d) { el.innerHTML = "<span data-safe-style='color:var(--text-muted)'>—</span>"; return; }
    if (!d.anomalies || !d.anomalies.length) {
      const sf = esc(String(d.spikeFactor)), self = esc(String(d.selfFactor != null ? d.selfFactor : d.spikeFactor));
      el.innerHTML = d.assetCount < 2
        ? `<span data-safe-style='color:var(--text-muted)'>No event-rate spikes detected (only ${esc(String(d.assetCount))} asset${d.assetCount === 1 ? "" : "s"}; bucket ${esc(String(d.bucketMinutes))} min, peer ${sf}× / self ${self}×).</span>`
        : `<span data-safe-style='color:var(--text-muted)'>No event-rate spikes detected (bucket ${esc(String(d.bucketMinutes))} min, peer ${sf}× / self ${self}×).</span>`;
      return;
    }
    const TYPE_TIP = { peer: "busier than other assets in the same bucket", self: "bursting above this asset's own typical rate" };
    const rows = d.anomalies.map(a => {
      const sevColor = KC_SEV_COLOR[a.severity] || "var(--border-color)";
      const window = `${esc(a.bucketStart || "")} → ${esc(a.bucketEnd || "")}`;
      const methods = Array.isArray(a.methods) && a.methods.length ? a.methods : [a.kind || "peer"];
      const typeTip = methods.map(m => TYPE_TIP[m] || m).join("; ");
      const typeCell = methods.join(" + ");
      const baseTip = (a.kind === "self") ? "this asset's own median events per bucket" : "median events across all assets in this bucket";
      const evLink = a.eventIds && a.eventIds.length
        ? `<a href="#" class="anomaly-events" data-evids="${escAttr(a.eventIds.join(","))}" data-label="${escAttr((a.asset || "") + " · " + (a.bucketStart || ""))}" data-safe-style="font-size:11px;color:var(--accent);margin-left:6px" title="Filter the forensic timeline to exactly these ${a.eventIds.length} events">view ${a.eventIds.length} event${a.eventIds.length !== 1 ? "s" : ""}</a>`
        : "";
      // Immediate FP cascade (#12): one-click suppress the whole spike — marks every event in it false
      // positive (detection-misfire) via the batch endpoint, so a noisy/benign spike deflates at once
      // (anomalies recompute over FP-filtered events) and drops out of the baseline.
      const fpLink = a.eventIds && a.eventIds.length
        ? `<a href="#" class="anomaly-fp" data-evids="${escAttr(a.eventIds.join(","))}" data-label="${escAttr((a.asset || "") + " · " + (a.bucketStart || ""))}" data-safe-style="font-size:11px;color:var(--badge-warning-text);margin-left:8px" title="Mark all ${a.eventIds.length} events in this spike as false positive (detection-misfire) — the spike deflates and stops skewing the baseline">✗ mark spike FP</a>`
        : "";
      return `<tr>` +
        `<td><span class="sev-${esc(a.severity)}" data-safe-style="color:${sevColor};font-weight:bold">${esc(a.severity)}</span></td>` +
        `<td><strong>${esc(a.asset)}</strong>${evLink}${fpLink}</td>` +
        `<td title="${escAttr(typeTip)}">${esc(typeCell)}</td>` +
        `<td data-safe-style="color:var(--text-muted);font-size:11px">${window}</td>` +
        `<td title="events in this bucket for this asset">${esc(String(a.eventCount))}</td>` +
        `<td title="${escAttr(baseTip)}">${esc(String(a.medianCount))}</td>` +
        `<td title="eventCount ÷ baseline"><strong>${esc(String(a.ratio))}×</strong></td>` +
        `</tr>`;
    }).join("");
    const self = esc(String(d.selfFactor != null ? d.selfFactor : d.spikeFactor));
    el.innerHTML =
      `<div data-safe-style="color:var(--text-muted);font-size:11px;margin-bottom:6px">A spike is a lead. Check it against the raw timeline.<button type="button" class="q-tip" aria-label="About timeline anomalies" data-tip="An event-rate spike is a triage lead — a host flooding logs can be an attacker running recon, ransomware encrypting, or a noisy EDR rule. peer = busier than other assets this bucket; self = bursting above its own normal rate. Verify each against the raw timeline; suppress noise with the false-positive tag to drop it from the baseline. Bucket: ${esc(String(d.bucketMinutes))} min · peer ${esc(String(d.spikeFactor))}× / self ${self}×."></button></div>` +
      `<div class="vql-result-wrap" tabindex="0" role="region" aria-label="Timeline anomalies"><table class="vql-result"><thead><tr>` +
      `<th>Severity</th><th>Asset</th><th title="peer = vs other assets this bucket; self = vs this asset's own baseline">Type</th><th>Bucket</th><th>Events</th><th>Baseline</th><th>Ratio</th>` +
      `</tr></thead><tbody>${rows}</tbody></table></div>`;
  }
  // Immediate FP cascade (#12): mark every event in an anomaly spike false positive in one batch call.
  // The anomalies panel recomputes over FP-filtered events, so the suppressed spike deflates/disappears
  // and stops skewing the baseline; the single batch re-synthesis (kicked by the route) folds it in.
  // #3233: the same cascade preview as the mark modal (in place of a bare confirm), then the batch call.
  async function markAnomalySpikeFalsePositive(ids, label) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId || !ids.length) return;
    const items = ids.map(id => ({ kind: "event", ref: id, reason: "detection-misfire" }));
    const body = { items, reason: "detection-misfire", note: `anomaly spike suppressed (${label})` };
    const ok = await fpPreviewConfirm(caseId, body,
      `Mark all ${ids.length} event${ids.length === 1 ? "" : "s"} in this spike (${label}) as false positive? This also changes:`);
    if (!ok || document.getElementById("caseId").value.trim() !== caseId) return;
    fetch(`/cases/${caseId}/false-positive/batch`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }).then(() => { scheduleAnomaliesReload(); }).catch(() => {});
  }

  // The names the inline script calls by bare name. Everything else — this feature's state
  // included — stays inside the closure, which is the point of moving it.
  window.loadAnomalies = loadAnomalies;
  window.scheduleAnomaliesReload = scheduleAnomaliesReload;
  window.markAnomalySpikeFalsePositive = markAnomalySpikeFalsePositive;
})();
