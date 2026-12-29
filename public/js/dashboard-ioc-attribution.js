// The analyst's attribution label on an IOC (#2543): attacker / ours / responder / unknown. A chip
// beside the value and a small selector in the row's actions. The labels live in the case's own
// side file (GET/PUT /cases/:id/ioc-attribution), keyed by the lower-cased value. The IOC block-list
// export leaves an "ours" or "responder" value out, and such a mark on an IP, AWS key id or ARN tags
// that source's routine timeline rows trusted-activity (#2561, js/dashboard-trusted-activity.js).
// An "attacker" label on an address raises its events to High (#4029): this file asks first when the
// change is large, says what it did, and draws the row badge.
(function () {
  const LABELS = ["attacker", "ours", "responder", "unknown"];
  const LABEL_TEXT = {
    attacker: "attacker",
    ours: "ours (victim asset)",
    responder: "responder",
    unknown: "unknown",
  };
  let labels = {};
  let owner = null; // the case the loaded labels belong to; another case's labels are never shown
  let sent = 0;
  let shown = 0; // the newest save whose answer is on screen: a late older answer does not replace it

  function ownedLabels() {
    return typeof activeCaseId !== "undefined" && owner && owner === activeCaseId ? labels : {};
  }
  function keyOf(value) {
    return String(value == null ? "" : value).trim().toLowerCase();
  }
  // The IOC's own value first, then any value merged onto it — the server's attributionFor.
  function iocAttributionOf(ioc) {
    const map = ownedLabels();
    const own = map[keyOf(ioc && ioc.value)];
    if (own) return own.label;
    for (const a of (ioc && ioc.aliasValues) || []) {
      const hit = map[keyOf(a)];
      if (hit) return hit.label;
    }
    return null;
  }
  function repaint() {
    if (typeof renderIocsSoon === "function") return renderIocsSoon();
    if (typeof renderIocs === "function" && typeof DfirState !== "undefined" && DfirState.lastState())
      renderIocs(DfirScope.project(DfirState.lastState()).iocs || []);
  }
  function apply(caseId, map) {
    labels = map && typeof map === "object" ? map : {};
    owner = caseId;
    repaint();
  }
  function loadIocAttribution(caseId) {
    if (!caseId) return Promise.resolve();
    const before = sent;
    return fetch(`/cases/${encodeURIComponent(caseId)}/ioc-attribution`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`)))) // unknown is not "no labels"
      .then((m) => {
        if (typeof activeCaseId !== "undefined" && caseId !== activeCaseId) return;
        if (sent !== before && owner === caseId) return; // a label was saved meanwhile: its answer is newer
        apply(caseId, m);
      })
      .catch((err) => console.warn(`[DFIR] IOC labels failed to load: ${err && err.message}`));
  }
  // The chip beside the value: only when a label is set. The label is an enum, escaped anyway.
  function iocAttributionChip(ioc) {
    const label = iocAttributionOf(ioc);
    if (!label || !LABELS.includes(label)) return "";
    return ` <span class="ioc-attr-chip ioc-attr-${esc(label)}" title="Analyst label: ${escAttr(LABEL_TEXT[label])}">${esc(label)}</span>`;
  }
  // The selector in the actions cell. The value rides in data-value (escAttr), never in script.
  function iocAttributionSelect(ioc) {
    const cur = iocAttributionOf(ioc) || "";
    const opts = [`<option value=""${cur ? "" : " selected"}>label…</option>`]
      .concat(LABELS.map((l) => `<option value="${l}"${cur === l ? " selected" : ""}>${esc(LABEL_TEXT[l])}</option>`))
      .join("");
    return `<select class="ioc-attr-sel" aria-label="Label this indicator" title="Whose is this value? attacker / ours / responder / unknown" data-act="iocSetAttribution" data-act-on="change" data-value="${escAttr(String(ioc.value))}">${opts}</select>`;
  }
  // ── An attacker address raises its events to High (#4029) ─────────────────────────────────────────
  // Loose on purpose: the server decides what an address is. This only spares every other value the question.
  function looksLikeAddress(value) {
    const v = String(value == null ? "" : value).trim();
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (/^[0-9a-f:.]+$/i.test(v) && v.split(":").length > 2);
  }
  // Whether this change puts the attacker label on an address or takes it off; null when the case's
  // labels could not be read.
  function touchesAttacker(value, label) {
    if (owner !== activeCaseId) return null;
    const hit = labels[keyOf(value)];
    return (label === "attacker") !== (!!hit && hit.label === "attacker");
  }
  // What the change would do, or null when the count could not be read.
  function loadImpact(caseId, value, label) {
    const q = `value=${encodeURIComponent(value)}&label=${encodeURIComponent(label || "none")}`;
    return fetch(`/cases/${encodeURIComponent(caseId)}/ioc-attribution/impact?${q}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((i) => (i && Number.isFinite(i.raise) && Number.isFinite(i.lower) ? i : null))
      .catch(() => null);
  }
  const events = (n) => `${n} event${n === 1 ? "" : "s"}`;
  function questionFor(value, label, impact) {
    const undo = "You can undo it by removing the label.";
    if (label === "attacker")
      return impact
        ? `Label ${value} as attacker? This raises ${events(impact.raise)} to High. ${undo}`
        : `Label ${value} as attacker? This raises its Low and Medium events to High. They could not be counted. ${undo}`;
    const start = label ? `Label ${value} as ${label} instead of attacker?` : `Remove the attacker label from ${value}?`;
    return impact
      ? `${start} This returns ${events(impact.lower)} to their earlier grade.`
      : `${start} This returns its raised events to their earlier grade. They could not be counted.`;
  }
  // True to go on. A small change is not worth a question; one that could not be counted is.
  function mayChangeGrades(value, label, impact, touches) {
    const changed = impact ? impact.raise + impact.lower : 0;
    const ask = impact
      ? changed > impact.confirmAbove || (impact.confirmAbove === 0 && touches === true)
      : touches !== false;
    return !ask || window.confirm(questionFor(value, label, impact));
  }
  function doneMessage(value, impact) {
    const parts = [];
    if (impact.raise) parts.push(`${events(impact.raise)} raised to High`);
    if (impact.lower) parts.push(`${events(impact.lower)} returned to their earlier grade`);
    if (impact.refusedInbound)
      parts.push(`${impact.refusedInbound} refused inbound connection${impact.refusedInbound === 1 ? "" : "s"} left as they were`);
    if (impact.belowMinimum || impact.belowMinimumIsFloor)
      parts.push(
        `${impact.belowMinimum}${impact.belowMinimumIsFloor ? "+" : ""} in the super-timeline only, below the case minimum, not raised`,
      );
    return `${value}: ${parts.join("; ") || "no event changed grade"}.`;
  }
  const BASIS_TEXT = {
    observed: "it is the source address of this event",
    unconfirmed: "it is recorded as the source, but the log does not confirm who sent this address",
    destination: "it is the destination address of this event",
    claimed: "the sender claims it, and a sender can forge it",
  };
  // Outside the badges toggle, like the promoted badge: it says why the row is High.
  function attackerRaiseBadge(e) {
    const r = e && e.attackerRaise;
    if (!r) return "";
    const why = BASIS_TEXT[r.basis] ? `: ${BASIS_TEXT[r.basis]}` : "";
    const title = `Raised from ${r.from} because ${r.address} is labelled attacker${why}. Remove the label to return the event to ${r.from}.`;
    return ` <span class="ev-attacker-badge" title="${escAttr(title)}">attacker address</span>`;
  }

  // Ask first when the change moves many events, then save. A cancel paints the stored label back.
  // Only the newest choice for a value counts: an older one still being counted is dropped.
  const newest = new Map();
  async function setIocAttribution(value, label) {
    const caseId = typeof activeCaseId !== "undefined" ? activeCaseId : null;
    if (!caseId || !value) return;
    const key = `${caseId} ${keyOf(value)}`;
    const mine = {};
    newest.set(key, mine);
    if (!looksLikeAddress(value)) return saveIocAttribution(caseId, value, label, null);
    if (owner !== caseId) await loadIocAttribution(caseId);
    const impact = await loadImpact(caseId, value, label);
    // Superseded, or the analyst moved to another case while it was counted.
    if (newest.get(key) !== mine || caseId !== activeCaseId) return;
    const touches = touchesAttacker(value, label);
    if (!mayChangeGrades(value, label, impact, touches)) return repaint();
    const report = impact && (touches !== false || impact.raise + impact.lower > 0) ? impact : null;
    return saveIocAttribution(caseId, value, label, report);
  }
  // What the save did, from the server; the count made before it when the header is missing.
  function appliedRows(r, impact) {
    try {
      const done = JSON.parse(r.headers.get("X-Attacker-Rows"));
      return done ? { ...impact, raise: done.raised, lower: done.lowered } : impact;
    } catch {
      return impact;
    }
  }
  function applySaved(caseId, map, turn) {
    if (caseId !== activeCaseId || turn < shown) return;
    shown = turn;
    apply(caseId, map);
  }
  function saveIocAttribution(caseId, value, label, impact) {
    // The analyst's name for the custody entry, the same source the false-positive marking uses.
    const actor = typeof investigatorName === "function" ? investigatorName() : "";
    const body = { value, label: LABELS.includes(label) ? label : null, actor };
    const turn = ++sent;
    let applied = impact;
    return fetch(`/cases/${encodeURIComponent(caseId)}/ioc-attribution`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })
      .then((r) => {
        if (impact) applied = appliedRows(r, impact);
        return r.ok
          ? r.json()
          : r
              .json()
              .catch(() => ({}))
              .then((b) => {
                // The label can be saved when a later step failed: show it, and the server's own reason.
                if (b && b.map) applySaved(caseId, b.map, turn);
                return Promise.reject(new Error((b && b.error) || `HTTP ${r.status}`));
              });
      })
      .then((m) => {
        if (caseId !== activeCaseId) return;
        applySaved(caseId, m, turn);
        if (applied && typeof showToast === "function") showToast(doneMessage(value, applied), "success");
        if (typeof loadTrustedActivity === "function") loadTrustedActivity(caseId); // #2561
      })
      .catch((err) => {
        if (typeof showToast === "function") {
          showToast(`Could not finish the IOC label: ${err.message}`, "error");
          repaint();
        } else console.warn(`[DFIR] IOC label save failed: ${err.message}`);
      });
  }
  window.loadIocAttribution = loadIocAttribution;
  window.iocAttributionOf = iocAttributionOf;
  window.iocAttributionChip = iocAttributionChip;
  window.iocAttributionSelect = iocAttributionSelect;
  window.setIocAttribution = setIocAttribution;
  window.attackerRaiseBadge = attackerRaiseBadge;
})();
