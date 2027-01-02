// Second-look collection leads as playbook tasks (#3212).
//
// A request the second look could not answer from the raw archive is a collection lead. It used to be
// a line of text in the run's result, gone on the next reload. This list shows the LAST sweep's leads
// (from the server's record, so they survive a reload) and lets the analyst track each one as a
// Playbook task in one press; a tracked lead then says which task carries it.
//
// THE PRESS SENDS IDS ONLY — the sweep's timestamp and the lead's id. The server writes the task's
// words from its own record of the sweep, and refuses a tab that shows an older sweep.
//
// TWICE IS ONCE. A lead in flight cannot be pressed again here, and the server's add is idempotent
// on top, so two tabs pressing together still make one task.
//
// EVERY SERVER STRING IS ESCAPED: a lead's words are built from case text and model output.
//
// IIFE-wrapped, no module-scope DOM work (the script loads in <head>): same contract as
// js/dashboard-second-look.js, which calls loadSecondLookLeads() whenever it re-measures.
(function () {
  let leCaseId = "";
  let leData = null; // the last GET /second-look/leads answer for leCaseId
  let leLoadError = "";
  let leMessage = ""; // the outcome of the last press, or why it failed
  let leGen = 0; // the latest GET
  let leVisit = 0; // bumps on every case change; a press resolving for an older visit is dropped
  const lePending = new Set(); // lead ids whose press is in flight

  function leadItemHtml(l) {
    const scope = l.scope ? ` <span class="sl-muted sl-lead-scope">(${esc(l.scope)})</span>` : "";
    const text = `<span class="sl-lead-text">${esc(l.request)}</span>${scope}`;
    if (l.task) {
      const ref = l.task.shortId ? `${esc(l.task.shortId)} · ${esc(l.task.status)}` : esc(l.task.status);
      return `<li class="sl-lead">${text} <span class="sl-lead-tracked" title="This lead is on the Playbook">✓ Tracked as ${ref}</span></li>`;
    }
    if (!l.id) {
      return `<li class="sl-lead">${text} <span class="sl-muted">(run the second look again to track this one)</span></li>`;
    }
    if (!l.trackable) return `<li class="sl-lead">${text}</li>`;
    const busy = lePending.has(l.id);
    return (
      `<li class="sl-lead">${text} <button type="button" class="sl-lead-track" data-sl-track="${esc(l.id)}"` +
      `${busy ? " disabled" : ""} title="Add this lead to the Playbook as a task, linked to the synthesis run that asked for it">` +
      `${busy ? "Tracking…" : "Track as collection task"}</button></li>`
    );
  }

  function renderSecondLookLeads() {
    const box = document.getElementById("secondLookLeads");
    if (!box) return;
    const leads = leData && Array.isArray(leData.leads) ? leData.leads : [];
    if (!leCaseId || !leads.length) {
      box.innerHTML = leLoadError && leCaseId ? `<p class="sl-line sl-muted">${esc(leLoadError)}</p>` : "";
      return;
    }
    box.innerHTML =
      `<p class="sl-line"><strong>Collection leads from the last second look</strong> — searches that found no` +
      ` matching rows in the raw archive. Track one to put it on the Playbook as a task.</p>` +
      `<ul class="sl-lead-list">${leads.map(leadItemHtml).join("")}</ul>` +
      (leData.trackingError ? `<p class="sl-line sl-warn">${esc(String(leData.trackingError))}</p>` : "") +
      (leMessage ? `<p class="sl-line sl-muted" role="status">${esc(leMessage)}</p>` : "") +
      (leLoadError ? `<p class="sl-line sl-muted">${esc(leLoadError)}</p>` : "");
  }

  /** Load the last sweep's leads. An empty caseId clears the list (case disconnected). */
  function loadSecondLookLeads(caseId) {
    const id = caseId || "";
    // A read queued for a lane can run after the analyst left its case: it must not take the panel.
    const left = () => {
      const box = document.getElementById("caseId");
      return !!id && !!box && box.value.trim() !== id;
    };
    if (left()) return Promise.resolve();
    const switched = id !== leCaseId;
    if (switched) {
      leData = null;
      leMessage = "";
      lePending.clear();
      leVisit++;
    }
    leCaseId = id;
    leLoadError = "";
    const gen = ++leGen;
    // The previous case's leads leave the screen at once, not when this case's answer lands.
    if (switched || !id) renderSecondLookLeads();
    if (!id) return Promise.resolve();
    return fetch(`/cases/${encodeURIComponent(id)}/second-look/leads`)
      .then((r) => r.json().then((body) => ({ ok: r.ok, code: r.status, body })))
      .then((r) => {
        if (left() || leCaseId !== id || leGen !== gen) return;
        if (!r.ok) throw new Error(r.body && r.body.error ? String(r.body.error) : `HTTP ${r.code}`);
        leData = r.body && typeof r.body === "object" ? r.body : null;
      })
      .catch((err) => {
        if (left() || leCaseId !== id || leGen !== gen) return;
        // The words already on screen stay; only the tracked state could not be refreshed.
        leLoadError = `Could not load the collection leads (${String((err && err.message) || err)}).`;
      })
      .finally(() => {
        if (!left() && leCaseId === id && leGen === gen) renderSecondLookLeads();
      });
  }

  function trackSecondLookLead(leadId) {
    const caseId = leCaseId;
    const visit = leVisit;
    if (!caseId || !leData || !leadId || lePending.has(leadId)) return;
    lePending.add(leadId);
    leMessage = "";
    renderSecondLookLeads();
    return fetch(`/cases/${encodeURIComponent(caseId)}/second-look/leads/track`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sweptAt: leData.sweptAt || "", leadId }),
    })
      .then((r) => r.json().then((body) => ({ ok: r.ok, code: r.status, body })))
      .then((r) => {
        if (leVisit !== visit) return;
        if (!r.ok) {
          leMessage = `Could not track this lead: ${r.body && r.body.error ? String(r.body.error) : `HTTP ${r.code}`}`;
          return;
        }
        const t = r.body && r.body.task;
        const ref = t && t.shortId ? t.shortId : "a task";
        leMessage = r.body && r.body.created ? `Added to the Playbook as ${ref}.` : `Already on the Playbook as ${ref}.`;
        if (typeof loadPlaybook === "function") loadPlaybook(caseId);
      })
      .catch((err) => {
        if (leVisit !== visit) return;
        leMessage = `Could not track this lead: ${String((err && err.message) || err)}`;
      })
      .finally(() => {
        if (leVisit !== visit) return;
        lePending.delete(leadId);
        // Re-read so the row shows the task the server holds, whichever press created it.
        loadSecondLookLeads(caseId);
      });
  }

  function initSecondLookLeads() {
    const box = document.getElementById("secondLookLeads");
    if (!box) return;
    box.addEventListener("click", (e) => {
      const btn = e && e.target && typeof e.target.closest === "function" ? e.target.closest("[data-sl-track]") : null;
      if (!btn || btn.disabled) return;
      e.stopPropagation();
      trackSecondLookLead(btn.getAttribute("data-sl-track"));
    });
    renderSecondLookLeads();
  }

  /** The Playbook changed (another tab, a delete, a status edit): re-read the tracked state. */
  function refreshSecondLookLeads(caseId) {
    if (caseId && caseId === leCaseId) loadSecondLookLeads(caseId);
  }

  window.loadSecondLookLeads = loadSecondLookLeads;
  window.refreshSecondLookLeads = refreshSecondLookLeads;
  window.trackSecondLookLead = trackSecondLookLead;
  window.initSecondLookLeads = initSecondLookLeads;
})();
