// Possible Entry Points (KEV) panel (#3598), plus the note on each triggering event's details.
//
// Exploitation-shaped activity (a web-server worker spawning a shell, a webshell written into a web
// root) on a host whose product — identified from the server's own process or the written file — has
// CISA KEV entries. Derived server-side on every read (GET /cases/:id/kev-entry-points); this file
// only renders it. Every row is an UNVERIFIED lead: KEV has no affected versions, so the panel says
// to confirm the build and updates as of the incident, and "Add as task" puts that step in the
// Playbook (the server builds the task text from its own rows; the browser sends the row id only).
//
// It also carries the KEV MATCHES (#3601): per event, the CVEs its matched Sigma rules name that are on
// CISA KEV — an "on CISA KEV" note in the event's details and a KEV badge on its timeline row. Those
// are KEV matches; the entry-point candidates are not, so the two never share a class or wording.
//
// AN IIFE classic script, like js/dashboard-collection-plan.js: it owns state (the last rows and the
// event-id index the timeline details read), which must not leak into the page's global scope.
(function () {
  let lastSignature = "";
  // Bumped per request: a response for an older request — or for a case the analyst has left —
  // is dropped instead of painting another case's candidates (#3598 review).
  let requestGen = 0;
  // eventId -> rows whose evidence includes that event; read by kevEntryNoteHtml() while the
  // timeline renders an event's details.
  let byEvent = new Map();
  // eventId -> { cveID, knownRansomware, note }[] — the #3601 KEV matches (server-built note wording).
  let kevByEvent = new Map();
  // The case both indexes were fetched for: while another case's response is pending, they answer "".
  let indexedCase = "";

  function rowsFor(map, e) {
    if (!e || indexedCase !== caseIdNow()) return [];
    return map.get(e.id) || [];
  }

  function caseIdNow() {
    const el = document.getElementById("caseId");
    return ((el && el.value) || "").trim();
  }

  function cveText(c) {
    const tags = [];
    if (c.knownRansomware) tags.push("ransomware");
    if (c.listedAfterEvidence)
      tags.push("listed by CISA after the first evidence");
    return (
      esc(c.cveID) +
      (tags.length
        ? ` <span class="kep-tag">(${esc(tags.join("; "))})</span>`
        : "")
    );
  }

  function rowHtml(r, caseId) {
    const more =
      r.candidateTotal > r.candidates.length
        ? `, +${r.candidateTotal - r.candidates.length} more`
        : "";
    const cves = r.candidates.map(cveText).join(", ") + esc(more);
    const ev = r.evidence
      .map(
        (e) =>
          `<a class="finding-jump" data-act="kepJump" data-eid="${escAttr(e.eventId)}" title="${escAttr(e.value)}">${esc(e.eventId)}</a>`,
      )
      .join(", ");
    const evMore =
      r.evidenceTotal > r.evidence.length
        ? esc(` +${r.evidenceTotal - r.evidence.length} more`)
        : "";
    const task = r.taskId
      ? `<span class="kep-task">In Playbook</span>`
      : `<button type="button" data-act="kepAddTask" data-case="${escAttr(caseId)}" data-row="${escAttr(r.id)}">Add as task</button>`;
    return (
      `<div class="kep-row">` +
      `<div><strong>${esc(r.host)}</strong> — ${esc(r.productLabel)} · ${r.candidateTotal} KEV CVE${r.candidateTotal === 1 ? "" : "s"}` +
      `${r.ransomwareTotal ? `, ${r.ransomwareTotal} with known ransomware use` : ""}</div>` +
      `<div>Candidates: ${cves}</div>` +
      `<div>Evidence: ${ev}${evMore}</div>` +
      `<div>${esc(r.collectStep)} ${task}</div>` +
      `</div>`
    );
  }

  function indexByEvent(rows) {
    const m = new Map();
    for (const r of rows) {
      // Every triggering event, not just the five linked in the panel.
      for (const id of r.noteEventIds || r.evidence.map((e) => e.eventId)) {
        const list = m.get(id) || [];
        list.push(r);
        m.set(id, list);
      }
    }
    return m;
  }

  async function renderKevEntryPoints() {
    const sec = document.getElementById("sec-kev-entry-points");
    const el = document.getElementById("kevEntryPoints");
    if (!sec || !el) return;
    const caseId = caseIdNow();
    const gen = ++requestGen;
    let data = null;
    if (caseId) {
      try {
        const r = await fetch(
          `/cases/${encodeURIComponent(caseId)}/kev-entry-points`,
        );
        data = r.ok ? await r.json() : null;
      } catch {
        data = null;
      }
    }
    if (gen !== requestGen || caseIdNow() !== caseId) return; // superseded, or the case changed
    const rows = data && Array.isArray(data.rows) ? data.rows : [];
    const matches =
      data && Array.isArray(data.sigmaMatches) ? data.sigmaMatches : [];
    const noted = indexedCase === caseId && byEvent.size + kevByEvent.size > 0; // notes on screen now
    byEvent = indexByEvent(rows);
    kevByEvent = new Map(matches.map((m) => [m.eventId, m.cves || []]));
    indexedCase = caseId;
    sec.dataset.gateOpen = rows.length ? "1" : "";
    el.innerHTML = rows.length
      ? `<div class="kep-caveat">Inferred from the product behind exploitation-shaped activity — not a CVE named in the evidence. KEV gives no affected versions: confirm the build and updates as of the incident before citing any of these as the entry point.</div>` +
        rows.map((r) => rowHtml(r, caseId)).join("")
      : "—";
    applySectionsVis();
    // The timeline may have rendered before these rows arrived: re-render once when they change, so
    // the note appears on the triggering events. The signature stops a fetch → render → fetch loop.
    const signature = JSON.stringify([
      caseId,
      rows.map((r) => [r.id, r.evidence.map((e) => e.eventId), r.taskId]),
      matches.map((m) => [
        m.eventId,
        (m.cves || []).map((c) => [c.cveID, !!c.knownRansomware, c.note]),
      ]),
    ]);
    if (signature !== lastSignature) {
      lastSignature = signature;
      if (!noted && byEvent.size + kevByEvent.size === 0) return; // no note to add, none to take away
      const st =
        typeof DfirState !== "undefined" ? DfirState.lastState() : null;
      if (st && typeof renderSoon === "function") renderSoon();
      else if (st && typeof render === "function") render(st);
    }
  }

  // The note in an event's expanded details; "" for an event that is no row's evidence.
  function kevEntryNoteHtml(e) {
    const rows = rowsFor(byEvent, e);
    if (!rows.length) return "";
    return rows
      .map(
        (r) =>
          `<span class="kep-note" title="Unverified: inferred from the product, not a CVE named in the evidence">` +
          `KEV entry-point candidates to verify — ${esc(r.productLabel)} on ${esc(r.host)}: ` +
          `${r.candidates
            .slice(0, 3)
            .map((c) => esc(c.cveID))
            .join(", ")}` +
          `${r.candidateTotal > 3 ? esc(` +${r.candidateTotal - 3} more`) : ""} (see Possible Entry Points)</span>`,
      )
      .join("<br>");
  }

  function matchCveLabel(c) {
    return c.cveID + (c.knownRansomware ? " (ransomware: known)" : "");
  }

  // #3601: the "on CISA KEV" note in an event's expanded details; "" for an event with no KEV match.
  function kevMatchNoteHtml(e) {
    const cves = rowsFor(kevByEvent, e);
    if (!cves.length) return "";
    return cves
      .map(
        (c) =>
          `<span class="kev-match-note" title="A CVE the matched Sigma rule names, listed in the CISA KEV catalog">` +
          `${esc(c.cveID)} on CISA KEV${c.knownRansomware ? " (ransomware: known)" : ""}` +
          ` — ${esc(c.note || "")}</span>`,
      )
      .join("<br>");
  }

  // #3601: the small KEV badge on the event's timeline row; "" for an event with no KEV match.
  function kevMatchBadgeHtml(e) {
    const cves = rowsFor(kevByEvent, e);
    if (!cves.length) return "";
    const tip =
      "On CISA KEV, named by the matched Sigma rule: " +
      cves.map(matchCveLabel).join(", ") +
      " — may indicate an exploitation attempt, not proof (see details)";
    return ` <span class="ev-badge-kev" title="${escAttr(tip)}">KEV</span>`;
  }

  async function kevEntryAddTask(btn) {
    // The case that rendered the row, never whichever case is open by the time of the click.
    const caseId = btn && btn.dataset.case;
    if (!caseId || caseId !== caseIdNow() || !btn.dataset.row) return;
    btn.disabled = true;
    try {
      const r = await fetch(
        `/cases/${encodeURIComponent(caseId)}/kev-entry-points/${encodeURIComponent(btn.dataset.row)}/task`,
        { method: "POST" },
      );
      if (!r.ok)
        throw new Error(
          (await r.json().catch(() => ({}))).error || "HTTP " + r.status,
        );
      await renderKevEntryPoints();
    } catch (err) {
      btn.disabled = false;
      btn.textContent =
        "Add as task (failed: " +
        (err && err.message ? err.message : "error") +
        ")";
    }
  }

  window.renderKevEntryPoints = renderKevEntryPoints;
  window.kevEntryNoteHtml = kevEntryNoteHtml;
  window.kevEntryAddTask = kevEntryAddTask;
  window.kevMatchNoteHtml = kevMatchNoteHtml;
  window.kevMatchBadgeHtml = kevMatchBadgeHtml;
})();
