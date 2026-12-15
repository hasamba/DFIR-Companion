// Analyst notebook — free-form case notes, some of which become tracked hypotheses — extracted
// from dashboard.html (issue #415, tier 3).
//
// Its one escape was a cross-module READ: dashboard-hypotheses.js's promoteToHypothesis() did
// `notebookEntries.find(e => e.id === id)`, reaching into this feature's array to build the
// notebook→hypothesis bridge from the far side. The bridge is fine; the reach is not. It asks
// notebookEntry(id) now, so the array stays private and the shape of an entry can change here
// without a second file silently depending on it.
(function () {
  "use strict";

  let notebookEntries = [];
  let nbEditingId = null;
  let notebookCaseId = null; // the case the list and the editor belong to
  // #2933: an action's (and a list read's) answer applies only in the generation it was sent in; it
  // moves when the owner changes (a cancel too), never on a same-case reload. nbSeq: the newest read.
  let nbGen = 0, nbSeq = 0;
  const nbLive = (caseId, gen = nbGen) => () => gen === nbGen && nbOnScreen(caseId);

  // #3225: half-written text kept per case IN MEMORY while the page is open (caseId -> { text, type,
  // editingId }), so a switch or a cancel no longer erases it. Not localStorage: case notes must not
  // stay at rest in the browser profile after the case is closed. Reload/close asks first instead.
  const nbDrafts = new Map();
  // The text on screen, unless it is an edit nobody changed (Edit pressed, nothing typed).
  function nbUnsavedText() {
    const box = document.getElementById("nbText");
    const text = box ? String(box.value || "") : "";
    if (!text.trim()) return "";
    const editing = nbEditingId ? notebookEntries.find((e) => e.id === nbEditingId) : null;
    return editing && editing.text === text ? "" : text;
  }
  function stashDraft() {
    if (!notebookCaseId) return;
    const text = nbUnsavedText();
    if (!text) return;
    const type = document.getElementById("nbType");
    nbDrafts.set(notebookCaseId, { text, type: type ? type.value : "note", editingId: nbEditingId });
  }
  // Put a case's kept text back, only into an empty box — never over what was typed since the reopen.
  function restoreDraft(caseId) {
    const draft = nbDrafts.get(caseId);
    nbDrafts.delete(caseId);
    const box = document.getElementById("nbText");
    if (!draft || !box || String(box.value || "").trim()) return;
    const kept = draft.editingId && notebookEntries.some((e) => e.id === draft.editingId);
    if (kept) nbStartEdit(draft.editingId, { focus: false }); // #3252: a restore must not grab focus
    box.value = draft.text;
    document.getElementById("nbType").value = draft.type;
    document.getElementById("nbMsg").textContent =
      draft.editingId && !kept
        ? "The entry you were editing is gone — your text is kept as a new entry."
        : "Restored your unsaved text.";
  }
  // A save that went through: its text is no longer unsaved, even if it answered after a switch.
  function dropSavedDraft(caseId, text) {
    const draft = nbDrafts.get(caseId);
    if (draft && draft.text.trim() === text) nbDrafts.delete(caseId);
  }

  // #3642: a failed read is not "No entries yet." It says so in #nbLoadErr (the shared
  // js/dashboard-load-error.js line, with Retry) and keeps the entries this case already showed;
  // nbListCase is the case whose real list is on screen. Without the helper a failure only blanks.
  let nbListCase = null;
  const nbLE = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn]("nbLoadErr", ...a);
  const nbRead = (u) => (typeof DfirLoadError !== "undefined" ? DfirLoadError.read(u)
    : fetch(u).then((r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })), () => ({ r: null, d: null })));
  function nbFailed(caseId, res) {
    if (nbListCase !== caseId) {
      const list = document.getElementById("nbList");
      if (list) list.innerHTML = ""; // blank, not "No entries yet." — nothing was read
    }
    nbLE("show", "the case notebook", res, { hasList: nbListCase === caseId, onRetry: () => loadNotebook(caseId) });
  }
  function clearNotebook(caseId) {
    if (document.getElementById("nbAddBtn")) stashDraft();
    nbGen++;
    nbListCase = null;
    nbLE("clear");
    notebookCaseId = caseId;
    notebookEntries = [];
    if (document.getElementById("nbAddBtn")) nbCancelEdit();
    renderNotebook();
  }
  // #2915: a cancelled or failed case load drops the notes (and a half-finished edit) and unchecks the
  // AI box; the next open — the same case included — reads both again.
  // #2940: another case opening does the same at the switch (this loader may never run for it).
  function onNotebookReset(caseId) {
    if (caseId !== null && caseId === notebookCaseId) return;
    nbAiSeq++;
    nbAiCase = caseId;
    const box = document.getElementById("nbAiToggle");
    if (box) box.checked = false;
    clearNotebook(caseId); // blank, not "No entries yet." — nothing was read (#3648)
  }
  const nbListenReset = () =>
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onNotebookReset);
  function loadNotebook(caseId) {
    if (!caseId || !nbOnScreen(caseId)) return; // #2933: a late caller (an edit's answer) for a case left
    nbListenReset();
    // A different case (#2442): its half-finished edit and entry list must not carry over — "Save
    // edit" would PATCH the old case's entry id into the new case. #3225: the text is stashed for
    // the case it was typed in and comes back when that case is opened again.
    if (caseId !== notebookCaseId) clearNotebook(caseId);
    const seq = ++nbSeq, live = nbLive(caseId);
    nbLE("busy");
    nbRead(`/cases/${caseId}/notebook`)
      .then((res) => {
        if (seq !== nbSeq || !live()) return; // a late answer for the case left behind, or before a cancel
        if (!(res.r && res.r.ok && Array.isArray(res.d))) return nbFailed(caseId, res);
        nbListCase = caseId;
        nbLE("clear");
        notebookEntries = res.d;
        renderNotebook();
        if (nbDrafts.has(caseId)) restoreDraft(caseId);
      })
      .catch(() => {});
  }

  // #2904: a load for another case unchecks the box at once (the server default) — the previous
  // case's choice must not show here; only the newest answer for the case on screen sets it.
  function nbOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  let nbAiCase = null;
  let nbAiSeq = 0;
  function loadNbAiToggle(caseId) {
    if (!nbOnScreen(caseId)) return; // a late caller for a case the analyst has left
    nbListenReset();
    const el = document.getElementById("nbAiToggle");
    if (nbAiCase !== caseId) {
      nbAiCase = caseId;
      if (el) el.checked = false;
    }
    const seq = ++nbAiSeq;
    fetch(`/cases/${caseId}/ai-control`)
      .then((r) => r.json())
      .then((c) => {
        if (el && seq === nbAiSeq && nbOnScreen(caseId)) el.checked = !!c.includeNotebook;
      })
      .catch(() => {});
  }

  function renderNotebook() {
    const el = document.getElementById("nbList");
    if (!el) return;
    // #3648: "No entries yet." is an answer — blank until this case's list has been read.
    if (!notebookEntries.length && (!notebookCaseId || nbListCase !== notebookCaseId)) {
      el.innerHTML = "";
      return;
    }
    if (!notebookEntries.length) {
      el.innerHTML =
        "<div data-safe-style='color:var(--text-muted);font-size:12px'>No entries yet.</div>";
      return;
    }
    el.innerHTML = notebookEntries
      .map((e) => {
        const who = e.author
          ? `<span data-safe-style="font-size:10px;color:var(--text-primary);font-weight:600">${esc(e.author)}</span>`
          : "";
        const ts = e.timestamp
          ? `<span data-safe-style="margin-left:auto;font-size:10px;color:var(--text-faint)">${esc(e.timestamp.slice(0, 16).replace("T", " "))} UTC</span>`
          : "";
        const promote = `<button class="nb-action-btn" data-act="promoteToHypothesis" data-id="${escAttr(e.id)}" title="Track this as a status-bearing hypothesis (Hypotheses panel)">→ Hypothesis</button>`;
        return (
          `<div class="nb-entry ${escAttr(e.type)}" data-id="${escAttr(e.id)}">` +
          `<div class="nb-entry-header"><span class="nb-type-badge ${escAttr(e.type)}">${esc(e.type)}</span>${who}${ts}</div>` +
          `<div class="nb-entry-text">${esc(e.text)}</div>` +
          `<div class="nb-entry-actions">` +
          promote +
          `<button class="nb-action-btn" data-act="nbStartEdit" data-id="${escAttr(e.id)}">Edit</button>` +
          `<button class="nb-action-btn del" data-act="nbDelete" data-id="${escAttr(e.id)}">Delete</button>` +
          `</div></div>`
        );
      })
      .join("");
  }

  // The Edit button focuses the box; putting a kept draft back passes { focus: false } (#3252).
  function nbStartEdit(id, opts = {}) {
    const entry = notebookEntries.find((e) => e.id === id);
    if (!entry) return;
    nbEditingId = id;
    document.getElementById("nbText").value = entry.text;
    document.getElementById("nbType").value = entry.type;
    document.getElementById("nbAddBtn").textContent = "Save edit";
    document.getElementById("nbMsg").textContent = "";
    if (opts.focus !== false) document.getElementById("nbText").focus();
  }

  function nbCancelEdit() {
    nbEditingId = null;
    document.getElementById("nbText").value = "";
    document.getElementById("nbType").value = "note";
    document.getElementById("nbAddBtn").textContent = "Add entry";
    document.getElementById("nbMsg").textContent = "";
  }

  function nbDelete(id) {
    const caseId = document.getElementById("caseId").value.trim(), live = nbLive(caseId);
    if (!caseId) return;
    fetch(`/cases/${caseId}/notebook/${id}`, { method: "DELETE" })
      .then(async (r) => {
        if (!live()) return; // #2933
        // A refused delete (a closed case answers 423, #2437) says why instead of failing silently.
        if (!r.ok) {
          const msg = document.getElementById("nbMsg");
          if (msg) msg.textContent = "failed: " + ((await r.json().catch(() => ({}))).error || "HTTP " + r.status);
        }
        loadNotebook(caseId);
      })
      .catch(() => {});
  }

  // Hypotheses (issue #140) live in public/js/dashboard-hypotheses.js.

  // What the hypotheses module needs to build the bridge: one entry, by id.
  function notebookEntry(id) {
    return notebookEntries.find((e) => e.id === id);
  }

  // The add / delete / edit controls, all binding to markup.
  function initNotebook() {
    document.getElementById("nbAddBtn").onclick = function () {
      const caseId = document.getElementById("caseId").value.trim();
      const text = document.getElementById("nbText").value.trim();
      const type = document.getElementById("nbType").value;
      const msg = document.getElementById("nbMsg");
      if (!caseId || !text) {
        msg.textContent = "text required";
        return;
      }
      msg.textContent = nbEditingId ? "saving…" : "adding…";
      const live = nbLive(caseId);
      if (nbEditingId) {
        fetch(`/cases/${caseId}/notebook/${nbEditingId}`, {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ text, type }),
        })
          .then(async (r) => {
            // The server's own sentence: a closed case answers 423 "reopen it before changing it" (#2437).
            if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || "HTTP " + r.status);
            return r.json();
          })
          .then(() => {
            dropSavedDraft(caseId, text); // #3225: even after a switch
            if (!live()) return; // #2933: not the reopened case's editor
            nbCancelEdit();
            loadNotebook(caseId);
          })
          .catch((e) => live() && (msg.textContent = "failed: " + e.message));
      } else {
        fetch(`/cases/${caseId}/notebook`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ text, type, author: investigatorName() }),
        })
          .then(async (r) => {
            // The server's own sentence: a closed case answers 423 "reopen it before changing it" (#2437).
            if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || "HTTP " + r.status);
            return r.json();
          })
          .then(() => {
            dropSavedDraft(caseId, text); // #3225: an add that landed after a switch is not offered back
            if (!live()) {
              // #3225: the case was left and reopened before this answered, so its text was put
              // back — clear it, or a second "Add entry" saves it twice.
              const box = document.getElementById("nbText");
              if (nbOnScreen(caseId) && notebookCaseId === caseId && !nbEditingId && box && box.value.trim() === text) {
                box.value = "";
                msg.textContent = "";
                loadNotebook(caseId);
              }
              return;
            }
            document.getElementById("nbText").value = "";
            msg.textContent = "";
            loadNotebook(caseId);
          })
          .catch((e) => live() && (msg.textContent = "failed: " + e.message));
      }
    };
    document
      .getElementById("nbAiToggle")
      .addEventListener("change", function () {
        const caseId = document.getElementById("caseId").value.trim();
        if (!caseId) {
          this.checked = !this.checked;
          return;
        }
        const live = nbLive(caseId);
        fetch(`/cases/${caseId}/ai-control`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            enabled: aiEnabled,
            includeNotebook: this.checked,
          }),
        }).catch(() => live() && (this.checked = !this.checked)); // #2933
      });
    // #3225: reload/close asks first while there is unsaved text on screen (other cases' kept
    // drafts are not counted — the prompt is about what the analyst is looking at).
    if (typeof addEventListener === "function")
      addEventListener("beforeunload", (e) => {
        if (!nbUnsavedText()) return;
        e.preventDefault();
        e.returnValue = "";
      });
  }

  window.initNotebook = initNotebook;
  window.loadNotebook = loadNotebook;
  window.loadNbAiToggle = loadNbAiToggle;
  window.nbDelete = nbDelete;
  window.nbStartEdit = nbStartEdit;
  window.notebookEntry = notebookEntry;
})();
