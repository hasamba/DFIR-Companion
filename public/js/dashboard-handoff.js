// Handoff Brief (#1406).
//
// What the case holds, what is open, what to check next — derived on the server from the case as
// it stands (GET /cases/:id/handoff) — plus the outgoing analyst's own note, which is a notebook
// entry of type "handoff" (POST /cases/:id/notebook, the existing route), so a re-synthesis never
// wipes it and the Notebook panel shows it with its own badge. "Copy as Markdown" hands the same
// brief to a shift log. A count is a count; the words are the analyst's.
//
// #3239: "Publish handoff" freezes the brief + note as a checkpoint (POST /cases/:id/handoff/checkpoints).
// The checkpoint picker opens one exactly as it was, with the "since this handoff" list both shifts
// share. The view (live or a checkpoint) owns `brief`/`markdown`, so Copy copies what is on screen.
//
// An IIFE for the same reason as js/dashboard-campaign-scope.js: this feature owns state.
// NOT AN ES MODULE: the inline script calls the published names below by bare name.
(function () {
  let brief = null;
  let markdown = "";
  let currentCaseId = "";
  let loadGen = 0;
  let status = "loading"; // "loading" | "loaded" | "error": a failed request is never an empty case
  let view = ""; // "" = the live brief; otherwise the id of the checkpoint on screen
  let frozen = null; // { checkpoint, sinceHandoff } for the checkpoint on screen
  let checkpointList = [];
  let pendingPublish = null; // { caseId, note, requestId } until the server confirms

  const when = (iso) => (iso ? String(iso).slice(0, 16).replace("T", " ") + " UTC" : "unknown");
  const num = (v) => Number(v || 0).toLocaleString("en-US");
  const more = (n, what) => (n > 0 ? `<li data-safe-style="color:var(--text-muted)">… and ${num(n)} more ${esc(what)}</li>` : "");
  const list = (items, render, notShown, what, empty) =>
    items.length || notShown
      ? `<ul data-safe-style="margin:2px 0 6px 18px;padding:0">${items.map(render).join("")}${more(notShown, what)}</ul>`
      : `<div data-safe-style="color:var(--text-muted);font-size:12px;margin:2px 0 6px 18px">${esc(empty)}</div>`;

  // #3233: the analyst's false-positive marks and the reason for each (absent → older server, nothing shown).
  function dismissalsHtml(b) {
    if (!b.dismissals) return "";
    const auto = b.automaticDismissals
      ? `<div data-safe-style="color:var(--text-muted);font-size:11px;margin-left:18px">${num(b.automaticDismissals)} automatic (IOC whitelist / NSRL) not listed</div>`
      : "";
    return `<h3 data-safe-style="font-size:13px;margin:10px 0 4px">Recent dismissals (marked false positive)</h3>` +
      `<div data-safe-style="font-size:12px">${list(b.dismissals, (d) => `<li>${esc(d.kind)}: ${esc(d.what)} — <b>${esc(d.reason)}</b>${d.note ? `: ${esc(d.note)}` : ""} <span data-safe-style="color:var(--text-muted)">(${esc(d.by)}, ${esc(when(d.at))})</span></li>`, b.dismissalsNotShown || 0, "dismissals", "none")}${auto}</div>`;
  }

  // #3239: open unknowns from other panels (absent → older server or the report path, nothing shown).
  function openWorkHtml(b) {
    let out = "";
    if (b.openCollections)
      out += `<h3 data-safe-style="font-size:13px;margin:10px 0 4px">Collection requests not yet satisfied</h3>` +
        `<div data-safe-style="font-size:12px">${list(b.openCollections, (c) => `<li>${esc(c.summary)}${c.question ? ` <span data-safe-style="color:var(--text-muted)">(for: ${esc(c.question)})</span>` : ""}</li>`, b.openCollectionsNotShown || 0, "requests", "none — every collection the analysis asked for has arrived")}</div>`;
    if (b.huntsNotDeployed)
      out += `<h3 data-safe-style="font-size:13px;margin:10px 0 4px">Suggested hunts not yet deployed <span data-safe-style="font-weight:normal;color:var(--text-muted);font-size:11px">(Velociraptor hunts suggested for open playbook tasks)</span></h3>` +
        `<div data-safe-style="font-size:12px">${list(b.huntsNotDeployed, (h) => `<li><span class="sev-${esc(String(h.severity).toLowerCase())}">[${esc(h.severity)}]</span> ${esc(h.title)} <span data-safe-style="color:var(--text-muted)">— ${h.targetHost ? `on ${esc(h.targetHost)}` : "fleet-wide"}</span></li>`, b.huntsNotDeployedNotShown || 0, "hunts", "none")}</div>`;
    return out;
  }

  const SINCE_LABEL = {
    "finding-new": "New finding",
    "finding-changed": "Finding changed",
    "finding-gone": "Finding no longer in the case",
    "status-change": "Status changed",
    "owner-change": "Owner changed",
    "question-answered": "Question answered",
    "question-unanswerable": "Question marked unanswerable",
    "question-reopened": "Question reopened",
    "question-new": "New open question",
    "collection-arrived": "Requested collection arrived",
    import: "Evidence imported",
  };

  // The frozen checkpoint's header: who published it, when, the full note, and what changed since.
  function checkpointHeaderHtml() {
    const c = frozen.checkpoint;
    const s = frozen.sinceHandoff || {};
    const since = s.error
      ? `<div data-safe-style="color:var(--danger, #b00);font-size:12px">What changed since could not be worked out (${esc(s.error)}). The handoff below is unaffected.</div>`
      : list(s.items || [], (i) => `<li><b>${esc(SINCE_LABEL[i.kind] || i.kind)}${i.reversal ? " (reversal)" : ""}:</b> ${esc(i.title)} <span data-safe-style="color:var(--text-muted)">— ${esc(i.detail)}</span></li>`, s.notShown || 0, "changes", "nothing changed since this handoff");
    return `<div data-safe-style="border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:8px">` +
      `<div data-safe-style="font-size:12px"><b>Published handoff</b> — ${esc(c.publishedBy)}, ${esc(when(c.publishedAt))}. Shown exactly as it was published.</div>` +
      (c.note ? `<div class="nb-entry handoff"><div class="nb-entry-text" data-safe-style="white-space:pre-wrap">${esc(c.note)}</div></div>` : "") +
      `<h3 data-safe-style="font-size:13px;margin:8px 0 4px">Since this handoff (${num(s.total || 0)})</h3><div data-safe-style="font-size:12px">${since}</div></div>`;
  }

  function renderPicker() {
    const sel = document.getElementById("handoffCheckpointSel");
    if (!sel) return;
    const opts = [`<option value="">Live brief — the case as it stands</option>`].concat(
      checkpointList.map((c) =>
        c.unreadable
          ? `<option value="" disabled>${esc(c.id)} — cannot be read by this version</option>`
          : `<option value="${escAttr(c.id)}"${c.id === view ? " selected" : ""}>Handoff ${esc(when(c.publishedAt))} — ${esc(c.publishedBy)}</option>`,
      ),
    );
    sel.innerHTML = opts.join("");
    sel.disabled = !checkpointList.length;
  }

  // #3230: analyst-recorded containment (absent → nothing tracked, or an older server).
  const CT_LABEL = { "not-contained": "not contained", "network-isolated": "network isolated", "persistence-removed": "persistence removed", reimaged: "reimaged", "verified-clean": "verified clean", "at-risk": "at risk", disabled: "disabled", "password-reset": "password reset", "sessions-revoked": "sessions/tokens revoked", "mfa-reset": "MFA reset" };
  function containmentHtml(b) {
    const c = b.containment;
    if (!c) return "";
    const per = (m) => Object.keys(m).filter((k) => Number(m[k]) > 0).map((k) => `${num(m[k])} ${esc(CT_LABEL[k] || k)}`).join(", ") || "none";
    return `<h3 data-safe-style="font-size:13px;margin:10px 0 4px">Containment (recorded by analysts)</h3>` +
      `<ul data-safe-style="margin:2px 0 6px 18px;padding:0;font-size:12px"><li>Hosts tracked: ${num(c.tracked.hosts)} — ${per(c.hosts)}</li><li>Accounts tracked: ${num(c.tracked.accounts)} — ${per(c.accounts)}</li></ul>` +
      `<div data-safe-style="font-size:12px">${list(c.rows, (r) => `<li>${r.kind === "host" ? "Host" : "Account"} <code>${esc(r.name)}</code>: <b>${esc(CT_LABEL[r.state] || r.state)}</b> <span data-safe-style="color:var(--text-muted)">(${esc(r.by)}, ${esc(when(r.since))})</span>${r.proof ? ` — proof: <code>${esc(r.proof)}</code>` : ""}</li>`, c.rowsNotShown || 0, "subjects", "none")}</div>`;
  }

  function renderBrief() {
    const el = document.getElementById("handoffPanel");
    if (!el) return;
    if (status === "loading") {
      el.innerHTML = `<div data-safe-style='color:var(--text-muted);font-size:12px'>Loading…</div>`;
      return;
    }
    if (status === "error") {
      el.innerHTML = `<div data-safe-style='color:var(--danger, #b00);font-size:12px'>The handoff brief could not be loaded (${esc((brief && brief.error) || "request failed")}). Nothing here says the case is empty.</div>`;
      return;
    }
    const b = brief;
    const f = b.findings;
    const sev = Object.keys(f.bySeverity).map((k) => `${esc(k)} ${num(f.bySeverity[k])}`).join(", ");
    const notes = b.handoffNotes.length
      ? b.handoffNotes
          .map(
            (n, i) =>
              `<div class="nb-entry handoff" data-safe-style="${i ? "opacity:.8" : ""}"><div class="nb-entry-header"><span class="nb-type-badge handoff">handoff</span><span data-safe-style="font-weight:600;color:var(--text-primary)">${esc(n.author)}</span><span data-safe-style="margin-left:auto;color:var(--text-faint)">${esc(when(n.timestamp))}</span></div><div class="nb-entry-text">${esc(n.text)}</div></div>`,
          )
          .join("") + (b.handoffNotesNotShown ? `<div data-safe-style="font-size:11px;color:var(--text-muted)">… and ${num(b.handoffNotesNotShown)} earlier note${b.handoffNotesNotShown === 1 ? "" : "s"} in the notebook.</div>` : "")
      : `<div data-safe-style="color:var(--text-muted);font-size:12px">No handoff note recorded yet — write one below.</div>`;
    el.innerHTML = (view && frozen ? checkpointHeaderHtml() : "") + `
      <div data-safe-style="font-size:11px;color:var(--text-muted);margin-bottom:6px">Derived from the case as of ${esc(when(b.stateUpdatedAt))}${b.lastImport ? `; last import ${esc(when(b.lastImport.at))} (${esc(b.lastImport.kind)}${b.lastImport.source ? `, ${esc(b.lastImport.source)}` : ""})` : "; no import recorded"}; a count is not a conclusion.</div>
      <h3 data-safe-style="font-size:13px;margin:8px 0 4px">From the outgoing analyst</h3>
      ${notes}
      <h3 data-safe-style="font-size:13px;margin:10px 0 4px">What the case holds</h3>
      <ul data-safe-style="margin:2px 0 6px 18px;padding:0;font-size:12px">
        <li>Findings: ${num(f.byStatus.open + f.byStatus.confirmed + f.byStatus.dismissed)} (${num(f.byStatus.open)} open, ${num(f.byStatus.confirmed)} confirmed, ${num(f.byStatus.dismissed)} dismissed) — ${sev}</li>
        <li>IOCs: ${num(b.iocs.total)}${b.iocs.unenriched ? ` (${num(b.iocs.unenriched)} not yet checked by any provider)` : ""}</li>
      </ul>
      <h3 data-safe-style="font-size:13px;margin:10px 0 4px">Open</h3>
      <div data-safe-style="font-size:12px"><b>Findings still open (${num(f.openTotal)}; ${num(f.inProgress)} in progress, ${num(f.unassigned)} unassigned)</b>
      ${list(f.open, (x) => `<li><span class="sev-${esc(String(x.severity).toLowerCase())}">[${esc(x.severity)}]</span> ${esc(x.title)} <code>${esc(x.id)}</code>${x.assignee ? ` — ${esc(x.assignee)}` : ""}${x.workflowStatus ? ` <span data-safe-style="color:var(--text-muted)">(${esc(x.workflowStatus)})</span>` : ""}</li>`, f.openNotShown, "findings", "none")}
      <b>Key questions not answered</b>
      ${list(b.questions, (q) => `<li>(${esc(q.status)}) ${esc(q.question)}${q.pointer ? ` <span data-safe-style="color:var(--text-muted)">— ${esc(q.pointer)}</span>` : ""}</li>`, b.questionsNotShown, "questions", "none")}
      <b>Hypotheses still open</b>
      ${list(b.hypotheses, (h) => `<li>${esc(h.title)}</li>`, b.hypothesesNotShown, "hypotheses", "none")}
      <b>Threads open</b>
      ${list(b.threads, (t) => `<li>${esc(t.description)} <span data-safe-style="color:var(--text-muted)">(since ${esc(when(t.openedAt))})</span></li>`, b.threadsNotShown, "threads", "none")}</div>
      <h3 data-safe-style="font-size:13px;margin:10px 0 4px">Check next</h3>
      <div data-safe-style="font-size:12px">${list(b.nextSteps, (n) => `<li>[${esc(n.priority)}] ${n.stale ? `<span data-safe-style="color:var(--sev-medium)">(stale — its support was marked false positive)</span> ` : ""}${esc(n.action)}${n.pointer ? ` <span data-safe-style="color:var(--text-muted)">— ${esc(n.pointer)}</span>` : ""}</li>`, b.nextStepsNotShown, "steps", "no critical or high next step recorded")}</div>` +
      dismissalsHtml(b) +
      containmentHtml(b) +
      openWorkHtml(b);
  }

  // #3502: a failed read keeps the picker's list and says so beside it; only the newest read paints.
  // The line is the shared one (dashboard-load-error.js); without it a failure just keeps the list.
  let cpSeq = 0;
  let cpLoadedFor = ""; // the case whose list the picker holds from a real answer
  const cpLE = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn]("handoffCheckpointErr", ...a);
  function loadCheckpointList(caseId) {
    const seq = ++cpSeq;
    const url = `/cases/${encodeURIComponent(caseId)}/handoff/checkpoints`;
    if (cpLoadedFor !== caseId) cpLE("clear");
    cpLE("busy");
    (typeof DfirLoadError !== "undefined" ? DfirLoadError.read(url) : fetch(url).then((r) => r.json().then((d) => ({ r, d }))))
      .then((res) => {
        if (currentCaseId !== caseId || seq !== cpSeq) return;
        const d = res.d;
        if (!(res.r && res.r.ok && d && Array.isArray(d.checkpoints)))
          return cpLE("show", "the published checkpoints", res, { hasList: cpLoadedFor === caseId, onRetry: () => loadCheckpointList(caseId) });
        cpLoadedFor = caseId;
        cpLE("clear");
        checkpointList = d.checkpoints;
        renderPicker();
      })
      .catch(() => {});
  }

  // Open one published checkpoint as it was. The guard keys on case AND checkpoint, so a slow answer
  // for an earlier pick never replaces the one the analyst chose since.
  function openCheckpoint(id) {
    if (!id) return loadHandoff(currentCaseId);
    const caseId = currentCaseId;
    loadCheckpointList(caseId); // another analyst may have published since this panel loaded
    view = id;
    frozen = null;
    brief = null;
    markdown = "";
    status = "loading";
    renderBrief();
    const gen = ++loadGen;
    fetch(`/cases/${encodeURIComponent(caseId)}/handoff/checkpoints/${encodeURIComponent(id)}`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((d) => {
        if (currentCaseId !== caseId || view !== id || loadGen !== gen) return;
        if (!d || !d.checkpoint || !d.checkpoint.brief || !d.checkpoint.brief.findings) throw new Error("malformed checkpoint");
        frozen = d;
        brief = d.checkpoint.brief;
        markdown = typeof d.checkpoint.markdown === "string" ? d.checkpoint.markdown : "";
        status = "loaded";
        renderBrief();
      })
      .catch((err) => {
        if (currentCaseId !== caseId || view !== id || loadGen !== gen) return;
        brief = { error: String((err && err.message) || err) };
        status = "error";
        renderBrief();
      });
  }

  function loadHandoff(caseId) {
    if (currentCaseId !== caseId) (checkpointList = []), (cpLoadedFor = "");
    currentCaseId = caseId;
    view = "";
    frozen = null;
    loadCheckpointList(caseId);
    renderPicker();
    brief = null;
    markdown = "";
    status = "loading";
    renderBrief();
    const gen = ++loadGen;
    // A late answer for a case the user has left, or an older load, never overwrites the panel.
    fetch(`/cases/${encodeURIComponent(caseId)}/handoff`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((d) => {
        if (currentCaseId !== caseId || view || loadGen !== gen) return;
        if (!d || !d.brief || !d.brief.findings) throw new Error("malformed brief");
        brief = d.brief;
        markdown = typeof d.markdown === "string" ? d.markdown : "";
        status = "loaded";
        renderBrief();
      })
      .catch((err) => {
        if (currentCaseId !== caseId || view || loadGen !== gen) return;
        brief = { error: String((err && err.message) || err) };
        status = "error";
        renderBrief();
      });
  }

  // Disabling the focused button during a request drops keyboard focus to <body> (#3870). Give it
  // back when the button is re-enabled, unless the analyst has since moved focus somewhere else.
  function refocusIfDropped(btn, hadFocus) {
    const active = document.activeElement;
    if (hadFocus && (!active || active === document.body) && typeof btn.focus === "function") btn.focus();
  }

  function initHandoff() {
    const msg = document.getElementById("handoffMsg");
    const say = (t, bad) => {
      if (!msg) return;
      msg.textContent = t;
      msg.style.color = bad ? "var(--danger, #b00)" : "var(--text-muted)";
    };
    const save = document.getElementById("handoffSaveBtn");
    if (save)
      save.onclick = () => {
        const ta = document.getElementById("handoffText");
        const text = (ta && ta.value.trim()) || "";
        if (!text || !currentCaseId) return say("Write the note first.", true);
        const hadFocus = document.activeElement === save;
        save.disabled = true;
        fetch(`/cases/${encodeURIComponent(currentCaseId)}/notebook`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text, type: "handoff", author: typeof investigatorName === "function" ? investigatorName() : "" }),
        })
          .then(async (r) => {
            if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `HTTP ${r.status}`); // 423 on a closed case (#2437)
            ta.value = "";
            say("Handoff note saved to the notebook.");
            loadHandoff(currentCaseId);
            if (typeof loadNotebook === "function") loadNotebook(currentCaseId);
          })
          .catch((err) => say(`Could not save: ${String((err && err.message) || err)}`, true))
          .finally(() => {
            save.disabled = false;
            refocusIfDropped(save, hadFocus);
          });
      };
    const pick = document.getElementById("handoffCheckpointSel");
    if (pick) pick.onchange = () => openCheckpoint(pick.value);
    const publish = document.getElementById("handoffPublishBtn");
    if (publish)
      publish.onclick = () => {
        if (!currentCaseId) return;
        const ta = document.getElementById("handoffText");
        const note = (ta && ta.value.trim()) || "";
        if (!confirm(`Publish a handoff checkpoint${note ? " with this note" : " (no note typed)"}? The brief is frozen as it stands now; both shifts can open it later and see what changed since.`)) return;
        // A retry of the same draft in the same case reuses the request id, so a publish whose answer
        // was lost is not published twice (the server returns the stored checkpoint).
        if (!pendingPublish || pendingPublish.caseId !== currentCaseId || pendingPublish.note !== note)
          pendingPublish = {
            caseId: currentCaseId,
            note,
            requestId: typeof crypto !== "undefined" && crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`,
          };
        const { requestId, caseId } = pendingPublish;
        const hadFocus = document.activeElement === publish;
        publish.disabled = true;
        fetch(`/cases/${encodeURIComponent(caseId)}/handoff/checkpoints`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ note, requestId, author: typeof investigatorName === "function" ? investigatorName() : "" }),
        })
          .then(async (r) => {
            const d = await r.json().catch(() => ({}));
            if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`); // 423 on a closed case (#2437)
            if (pendingPublish && pendingPublish.requestId === requestId) pendingPublish = null;
            // The analyst may have switched case while this was in flight: touch nothing of the new one.
            if (currentCaseId !== caseId) return;
            if (ta && ta.value.trim() === note) ta.value = "";
            say(d.noteSaved === false ? "Handoff published. The note is in the checkpoint, but adding it to the notebook failed." : "Handoff published.");
            loadHandoff(caseId);
            if (note && typeof loadNotebook === "function") loadNotebook(caseId);
            if (typeof loadCockpit === "function") loadCockpit(caseId);
          })
          .catch((err) => {
            if (currentCaseId === caseId) say(`Could not publish: ${String((err && err.message) || err)}`, true);
          })
          .finally(() => {
            publish.disabled = false;
            refocusIfDropped(publish, hadFocus);
          });
      };
    const copy = document.getElementById("handoffCopyBtn");
    if (copy)
      copy.onclick = () => {
        if (!markdown) return say("Nothing to copy yet.", true);
        const done = () => say("Brief copied as Markdown.");
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(markdown).then(done, () => fallbackCopy(done));
        else fallbackCopy(done);
      };
    function fallbackCopy(done) {
      const ta = document.createElement("textarea");
      ta.value = markdown;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        done();
      } catch (e) {
        say("Copy failed — select the text in the notebook instead.", true);
      }
      ta.remove();
    }
  }

  window.loadHandoff = loadHandoff;
  // The cockpit's "Since the last handoff" card opens the checkpoint it names (#3239).
  window.openHandoffCheckpoint = (caseId, id) => {
    if (caseId !== currentCaseId) {
      currentCaseId = caseId;
      checkpointList = [];
      cpLoadedFor = "";
    }
    openCheckpoint(id);
  };
  window.initHandoff = initHandoff;
})();
