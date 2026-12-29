// Chain of custody (#231) (#415 tier 3).
//
// The button wiring comes with it. `initCustodyButtons` is a named IIFE rather than a function
// declaration, so a walk over top-level declarations does not see it — and it writes two of this
// feature's three cells, which is exactly why it had to travel with them.
//
// AN IIFE, unlike js/dashboard-tagger.js and js/dashboard-kev.js. Those hold no state, so their
// top-level declarations were harmless. This feature owns state, and a top-level `let` in a
// classic script joins the global LEXICAL environment — reachable by name from every other script
// on the page, which is the hazard js/dashboard-state.js sets out at length. Wrapping it is what
// makes "feature-local" true rather than merely intended.
//
// NOT AN ES MODULE: the inline script calls the published names below by bare name.
(function () {
  // ── Chain of Custody (#231) ───────────────────────────────────────────────────────────
  // Every artifact this case has stored, grouped with the full sequence of events that touched
  // it. Grouped by artifact rather than shown as a flat log because the question an analyst has
  // is "what happened to THIS piece of evidence" — the same reasoning as the report appendix.
  // Verification state is filled in by "Verify now" (a re-hash of every artifact, which is far
  // too heavy to run just because a panel rendered).
  let custodyRecords = [];
  let custodyFailedPaths = new Set();
  // Stored evidence files no custody entry describes (#3182): no record, so no row of their own.
  let custodyUnrecorded = [];
  let custodyVerifiedAt = null;
  // #3502: a valid answer seen for this case; the shared load-error line (fails open without it).
  let custodyLoaded = false;
  const le = () => (typeof DfirLoadError === "undefined" ? null : DfirLoadError);
  const custodyRead = (u) => (le() ? le().read(u) : fetch(u).then(r => r.json().then(d => ({ r, d }))));
  const custodyOk = (res) => (le() ? le().ok(res, "records") : !!(res.r.ok && res.d && Array.isArray(res.d.records)));

  function renderCustody() {
    const el = document.getElementById("custodyPanel");
    if (!el) return;
    if (!custodyRecords.length) {
      // #3502: the empty sentence only after a real answer for this case, never after a failed read.
      el.innerHTML = custodyLoaded ? "<div data-safe-style='color:var(--text-muted);font-size:12px'>No custody records for this case yet. Artifacts are recorded automatically as screenshots and imports are stored.</div>" : "";
      return;
    }
    const byPath = custodyGroupByArtifact(custodyRecords);
    const rows = [];
    byPath.forEach((chain, path) => {
      const name = path.split(/[\\/]/).pop() || path;
      const last = chain[chain.length - 1];
      const failed = custodyFailedPaths.has(path);
      // A receipt-only artifact (every event `received`) arrived and was hashed but never stored, so
      // there is no file to re-hash: say that instead of implying it can be verified (#2111).
      const receiptOnly = chain.every(r => r.event === "received");
      // Bytes sent out (a SO-CRATES upload) that the case never stored: nothing to re-hash (#3242).
      const sentOnly = path.startsWith("sent:");
      const state = receiptOnly
        ? "<span data-safe-style='color:var(--text-muted)' title='The file was hashed on arrival but its bytes were not stored'>received — not stored</span>"
        : sentOnly
        ? "<span data-safe-style='color:var(--text-muted)' title='These bytes were hashed when they were sent out but were never stored in the case'>sent — not stored</span>"
        : failed
        ? "<span data-safe-style='color:#e5484d;font-weight:600' title='This artifact no longer matches its recorded hash, is missing, or could not be read'>&#9888; FAILED</span>"
        : (custodyVerifiedAt ? "<span data-safe-style='color:#46a758' title='Re-hashed and matching'>&#10003; verified</span>" : "<span data-safe-style='color:var(--text-muted)'>&mdash;</span>");
      const events = chain.map(r => `<tr data-safe-style="border-bottom:1px solid var(--border-color)">
          <td data-safe-style="padding:3px 8px;white-space:nowrap;color:var(--text-muted)">${esc(String(r.seq ?? ""))}</td>
          <td data-safe-style="padding:3px 8px;white-space:nowrap">${esc(r.event || "collected")}</td>
          <td data-safe-style="padding:3px 8px;white-space:nowrap;color:var(--text-muted)" title="${escAttr(r.collectedAt)}">${activityTimeAgo(r.collectedAt)}</td>
          <td data-safe-style="padding:3px 8px;white-space:nowrap">${esc(r.collectedBy)}</td>
          <td data-safe-style="padding:3px 8px">${esc(r.source)}</td>
          <td data-safe-style="padding:3px 8px;white-space:nowrap;color:var(--text-muted)">${esc(r.trigger)}</td>
        </tr>`).join("");
      rows.push(`<details data-safe-style="border-bottom:1px solid var(--border-color)">
        <summary class="custody-row-summary">
          <span class="custody-name" title="${escAttr(path)}">${esc(name)}</span>
          <span class="custody-count">${chain.length} event${chain.length === 1 ? "" : "s"}</span>
          <span class="custody-hashes"><code data-safe-style="color:var(--text-muted);font-size:11px" title="SHA-256 ${escAttr(last.sha256)}">${esc(String(last.sha256).slice(0, 12))}&hellip;</code>${last.sha1 ? `<code data-safe-style="color:var(--text-muted);font-size:11px" title="SHA-1 ${escAttr(last.sha1)}">${esc(String(last.sha1).slice(0, 8))}&hellip;</code>` : ""}</span>
          <span class="custody-state">${state}</span>
        </summary>
        <div data-safe-style="padding:4px 8px 10px">
          <div data-safe-style="font-size:11px;color:var(--text-muted);margin-bottom:4px;word-break:break-all">${esc(path)}</div>
          <div data-safe-style="font-size:11px;color:var(--text-muted);margin-bottom:4px;word-break:break-all">SHA-256 <code>${esc(last.sha256)}</code>${last.sha1 ? ` &middot; SHA-1 <code>${esc(last.sha1)}</code>` : ""}</div>
          <div class="custody-events">
          <table data-safe-style="width:100%;font-size:12px;border-collapse:collapse">
            <tr data-safe-style="color:var(--text-muted)"><td data-safe-style="padding:3px 8px">#</td><td data-safe-style="padding:3px 8px">Event</td><td data-safe-style="padding:3px 8px">When</td><td data-safe-style="padding:3px 8px">By</td><td data-safe-style="padding:3px 8px">Source</td><td data-safe-style="padding:3px 8px">Trigger</td></tr>
            ${events}
          </table>
          </div>
        </div>
      </details>`);
    });
    el.innerHTML = `<div data-safe-style="font-size:12px;color:var(--text-muted);margin-bottom:6px">${byPath.size} artifact${byPath.size === 1 ? "" : "s"}, ${custodyRecords.length} recorded event${custodyRecords.length === 1 ? "" : "s"}.</div>` + rows.join("") + unrecordedHtml();
  }

  // #3182: kept on disk (never deleted), listed so the gap in the chain is visible.
  function unrecordedHtml() {
    if (!custodyUnrecorded.length) return "";
    const items = custodyUnrecorded.map(m => {
      const name = String(m.artifactPath).split(/[\\/]/).pop() || m.artifactPath;
      const hash = m.actualSha256 ? ` <code data-safe-style="color:var(--text-muted);font-size:11px" title="SHA-256 ${escAttr(m.actualSha256)}">${esc(String(m.actualSha256).slice(0, 12))}&hellip;</code>` : (m.detail ? ` <span data-safe-style="color:var(--text-muted)">(${esc(m.detail)})</span>` : "");
      return `<li title="${escAttr(m.artifactPath)}">${esc(name)}${hash}</li>`;
    }).join("");
    return `<div data-safe-style="margin-top:8px;font-size:12px"><div data-safe-style="color:#e5484d;font-weight:600" title="These files are stored in the case but no custody entry records them — the entry could not be written when they arrived. The files are kept.">&#9888; ${custodyUnrecorded.length} file${custodyUnrecorded.length === 1 ? "" : "s"} stored with no custody record</div><ul data-safe-style="margin:4px 0 0 18px;padding:0">${items}</ul></div>`;
  }

  // #2904: is `caseId` still the case on screen? Fails open when there is no #caseId to read.
  function custodyOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  // #2904: a load for another case drops the previous case's records and verification result at
  // once — a blank panel, not "No custody records", which would be a claim about this case before
  // its answer — and frees the Verify button. Only the newest answer for the case on screen paints.
  let custodyCase = null;
  let custodySeq = 0;
  // #2929: Verify's generation. It moves only when the owner changes (a cancel included), never on a
  // same-case Refresh, so a verify sent before a cancel and a reopen of the same case paints nothing.
  let custodyGen = 0;
  function clearCustodyFor(caseId) {
    custodyGen++;
    custodyCase = caseId;
    custodyRecords = [];
    custodyFailedPaths = new Set();
    custodyUnrecorded = [];
    custodyVerifiedAt = null;
    custodyLoaded = false;
    if (le()) le().clear("custodyLoadErr");
    const el = document.getElementById("custodyPanel");
    if (el) el.innerHTML = "";
    const msg = document.getElementById("custodyVerifyMsg");
    if (msg) msg.textContent = "";
    const btn = document.getElementById("custodyVerifyBtn");
    if (btn) btn.disabled = false;
  }
  // #2915: a cancelled or failed case load blanks the panel too; the next open (same case too) reads again.
  // #2940: another case opening does the same at the switch (this loader may never run for it).
  function onCustodyReset(caseId) {
    if (caseId !== null && caseId === custodyCase) return;
    custodySeq++;
    clearCustodyFor(caseId);
  }
  function loadCustody(caseId) {
    if (!custodyOnScreen(caseId)) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onCustodyReset);
    if (custodyCase !== caseId) clearCustodyFor(caseId);
    const seq = ++custodySeq;
    if (le()) le().busy("custodyLoadErr");
    custodyRead(`/cases/${caseId}/custody`)
      .then(res => {
        if (seq !== custodySeq || !custodyOnScreen(caseId)) return;
        // #3502: only a real list replaces what is on screen; a failure says so and keeps it.
        if (!custodyOk(res)) return le() && le().show("custodyLoadErr", "the custody records", res, { hasList: custodyLoaded });
        custodyLoaded = true;
        if (le()) le().clear("custodyLoadErr");
        custodyRecords = res.d.records;
        renderCustody();
      })
      .catch(() => {});
    const link = document.getElementById("custodyManifestLink");
    if (link) link.href = `/cases/${caseId}/custody/manifest`;
  }

  // NOT an IIFE any more. It ran at its old position in the inline script — AFTER the custody
  // markup — but this is a <head> module, so running it here would call getElementById() before the
  // buttons exist and silently wire nothing. The page calls it where the IIFE used to run.
  function initCustodyButtons() {
    const verifyBtn = document.getElementById("custodyVerifyBtn");
    const refreshBtn = document.getElementById("custodyRefreshBtn");
    const msg = document.getElementById("custodyVerifyMsg");
    if (refreshBtn) refreshBtn.addEventListener("click", () => {
      const caseId = document.getElementById("caseId").value.trim();
      if (caseId) loadCustody(caseId);
    });
    if (!verifyBtn) return;
    verifyBtn.addEventListener("click", () => {
      const caseId = document.getElementById("caseId").value.trim();
      if (!caseId) return;
      verifyBtn.disabled = true;
      if (msg) msg.textContent = "Re-hashing evidence…";
      // #2904/#2929: only an answer for this verify's case and generation paints or frees the button.
      const gen = custodyGen;
      const live = () => gen === custodyGen && custodyOnScreen(caseId);
      // The synchronous verify endpoint: it re-reads every artifact, so it can take a while on a
      // case holding disk images. The button stays disabled until it answers.
      fetch(`/cases/${caseId}/custody/verify`)
        .then(r => r.ok ? r.json() : null)
        .then(d => {
          if (!live()) return;
          if (!d) { if (msg) msg.textContent = "Verification unavailable."; return; }
          const mismatches = d.mismatches || [];
          custodyUnrecorded = mismatches.filter(m => m.reason === "unrecorded");
          custodyFailedPaths = new Set(mismatches.filter(m => m.reason !== "unrecorded").map(m => m.artifactPath));
          custodyVerifiedAt = new Date().toISOString();
          const breaks = (d.chainBreaks || []).length;
          if (msg) {
            msg.textContent = d.ok
              ? "All artifacts verified, custody log intact."
              : `${custodyFailedPaths.size} artifact${custodyFailedPaths.size === 1 ? "" : "s"} failed${custodyUnrecorded.length ? `, ${custodyUnrecorded.length} file${custodyUnrecorded.length === 1 ? "" : "s"} stored with no custody record` : ""}${breaks ? `, ${breaks} custody-log chain break${breaks === 1 ? "" : "s"}` : ""}.`;
            msg.style.color = d.ok ? "#46a758" : "#e5484d";
          }
          renderCustody();
        })
        .catch(() => { if (msg && live()) msg.textContent = "Verification failed to run."; })
        .finally(() => { if (live()) verifyBtn.disabled = false; });
    });
  }

  // Ask the server to re-verify THIS case's stored evidence now that an analyst is looking at it
  // (#231). Fire-and-forget: the server returns 202 immediately and hashes in the background, and
  // throttles internally so flipping between cases re-hashes nothing. A 501 (no monitor wired) or
  // any transport error is ignored — verification is assurance, never a blocker on opening a case.
  function verifyCustodyOnOpen(caseId) {
    fetch(`/cases/${caseId}/custody/verify`, { method: "POST" }).catch(() => {});
  }

  // The names the inline script calls by bare name. Everything else — this feature's state
  // included — stays inside the closure, which is the point of moving it.
  window.initCustodyButtons = initCustodyButtons;
  window.loadCustody = loadCustody;
  window.verifyCustodyOnOpen = verifyCustodyOnOpen;
})();
