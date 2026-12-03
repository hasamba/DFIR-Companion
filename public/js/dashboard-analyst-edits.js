// Analyst edits to the Attack Path, the Narrative Timeline and key-question answers (#3215).
//
// What the analyst sees: an "✏ Edit" control on the Attack Path and on every key question (the
// narrative's own editor lives in js/dashboard-narrative.js). A saved edit carries "✎ Edited by
// <name> · <time>". Synthesis keeps the analyst's text; when it would have written something
// different, the section says "AI has a newer version" with Compare / Use AI version / Keep mine.
//
// Every string here is case data — the model writes from attacker-chosen evidence, the analyst
// types freely — so all of it goes through esc()/escAttr(). Buttons use data-act (CSP: no inline
// handlers) and the ACTIONS table in js/dashboard-data-act.js names each one explicitly.
//
// The AI text a decision is about rides on the button itself (data-ai-text). The server refuses an
// accept or keep-mine for any other version (409), so a version that arrived after the analyst
// compared can never be applied by a click on the older one.
(function () {
  "use strict";

  const SECTION_LABEL = { "attack-path": "Attack Path", narrative: "Narrative Timeline" };
  const STATUS_LABEL = {
    answered: "Answered",
    partial: "Partial",
    unknown: "Unknown",
    unanswerable: "Not answerable with available data",
  };

  // The one key question whose inline editor is open, with its draft. Kept here, not in the DOM,
  // because render() rewrites the Key Questions panel on every state push and would wipe it.
  let openQuestion = null; // { caseId, id, answer, status, base }

  const caseIdNow = () => (document.getElementById("caseId")?.value || "").trim();
  const shortTime = (iso) => String(iso || "").replace("T", " ").slice(0, 16);

  function markHtml(mark) {
    const who = mark.editedBy || "analyst";
    return (
      `<span class="ae-mark" title="${escAttr(`Written by ${who} on ${mark.editedAt || ""}. Synthesis keeps this text.`)}">` +
      `✎ Edited by ${esc(who)}${mark.editedAt ? ` · ${esc(shortTime(mark.editedAt))}` : ""}</span>`
    );
  }

  function compareHtml(mine, ai) {
    return (
      `<div class="ae-compare" hidden>` +
      `<div><div class="ae-compare-h">Yours (in the report)</div><div class="ae-compare-t">${esc(mine || "—")}</div></div>` +
      `<div><div class="ae-compare-h">AI version</div><div class="ae-compare-t">${esc(ai || "—")}</div></div>` +
      `</div>`
    );
  }

  function decisionButtons(attrs) {
    return (
      `<button type="button" class="ae-btn" data-act="analystEditCompare">Compare</button>` +
      `<button type="button" class="ae-btn" data-act="analystEditDecide" data-decision="accept-ai" ${attrs} title="Replace your text with the AI version and clear the edit mark">Use AI version</button>` +
      `<button type="button" class="ae-btn" data-act="analystEditDecide" data-decision="keep-mine" ${attrs} title="Keep your text and discard the AI version">Keep mine</button>`
    );
  }

  /** The edit mark under an Attack Path / Narrative section, with the AI-version note when one waits. */
  function sectionEditNoteHtml(section, mark, currentText) {
    if (!mark) return "";
    if (mark.aiVersion === undefined) return `<div class="ae-note">${markHtml(mark)}</div>`;
    const attrs = `data-kind="section" data-id="${escAttr(section)}" data-ai-text="${escAttr(mark.aiVersion)}"`;
    return (
      `<div class="ae-note">${markHtml(mark)} <span class="ae-pending">AI has a newer version</span> ${decisionButtons(attrs)}` +
      compareHtml(currentText, mark.aiVersion) +
      `</div>`
    );
  }

  /** The edit mark under a key-question answer. */
  function questionEditNoteHtml(q) {
    const mark = q && q.analystEdit;
    if (!mark) return "";
    const ai = mark.aiVersion;
    if (!ai) return `<div class="ae-note">${markHtml(mark)}</div>`;
    const attrs =
      `data-kind="question" data-id="${escAttr(q.id)}" data-ai-text="${escAttr(ai.answer)}" ` +
      `data-ai-status="${escAttr(ai.status)}"`;
    const label = (s) => STATUS_LABEL[s] || s;
    return (
      `<div class="ae-note">${markHtml(mark)} <span class="ae-pending">AI has a newer version</span> ${decisionButtons(attrs)}` +
      compareHtml(`${label(q.status)} — ${q.answer || ""}`, `${label(ai.status)} — ${ai.answer || ""}`) +
      `</div>`
    );
  }

  /** True while key question `id` has its inline answer editor open on this case. */
  function questionEditorOpen(id) {
    return !!openQuestion && openQuestion.caseId === caseIdNow() && openQuestion.id === id;
  }

  /** The Edit button on a key question, or its open editor. */
  function questionEditHtml(q) {
    if (!questionEditorOpen(q.id))
      return `<button type="button" class="ae-btn ae-edit" data-act="editQuestionAnswer" data-id="${escAttr(q.id)}" title="Write or correct this answer yourself. Synthesis keeps your answer.">✏ Edit</button>`;
    const opts = Object.keys(STATUS_LABEL)
      .map((s) => `<option value="${s}"${s === openQuestion.status ? " selected" : ""}>${esc(STATUS_LABEL[s])}</option>`)
      .join("");
    return (
      `<div class="ae-editor" data-id="${escAttr(q.id)}">` +
      `<textarea class="ae-text" data-id="${escAttr(q.id)}" aria-label="Answer">${esc(openQuestion.answer)}</textarea>` +
      `<div class="ae-row"><select class="ae-status" data-id="${escAttr(q.id)}" aria-label="Status">${opts}</select>` +
      `<button type="button" data-act="saveQuestionAnswer" data-id="${escAttr(q.id)}">Save</button>` +
      `<button type="button" class="ae-btn" data-act="cancelQuestionAnswer">Cancel</button>` +
      `<span class="ae-msg" data-id="${escAttr(q.id)}"></span></div></div>`
    );
  }

  function refreshState(caseId) {
    return fetch(`/cases/${encodeURIComponent(caseId)}/state`)
      .then((r) => r.json())
      .then((fresh) => caseIdNow() === caseId && render(fresh))
      .catch(() => {});
  }

  /** Send one write; on success re-read the case, on failure say why in `msgEl`. */
  function send(caseId, method, path, body, msgEl, onOk) {
    if (msgEl) msgEl.textContent = "saving…";
    return fetch(`/cases/${encodeURIComponent(caseId)}${path}`, {
      method,
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
      .then(async (r) => {
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
        return d;
      })
      .then((d) => {
        if (caseIdNow() !== caseId) return;
        if (onOk) onOk(d);
        if (msgEl) msgEl.textContent = d.warning ? "saved — but the Activity Log entry failed: " + d.warning : "";
        return refreshState(caseId);
      })
      .catch((e) => {
        if (caseIdNow() === caseId && msgEl) msgEl.textContent = "save failed: " + (e.message || "");
      });
  }

  function questionById(id) {
    return (DfirState.lastState()?.keyQuestions || []).find((q) => q.id === id);
  }

  function editQuestionAnswer(el) {
    const q = questionById(el.dataset.id);
    if (!q) return;
    bindDraftListeners();
    openQuestion = { caseId: caseIdNow(), id: q.id, answer: q.answer || "", status: q.status || "unknown", base: q.answer || "" };
    render(DfirState.lastState());
    const ta = document.querySelector(`#keyQuestions .ae-text[data-id="${CSS.escape(q.id)}"]`);
    if (ta) ta.focus();
  }

  function cancelQuestionAnswer() {
    openQuestion = null;
    render(DfirState.lastState());
  }

  function saveQuestionAnswer(el) {
    if (!openQuestion || openQuestion.id !== el.dataset.id) return;
    const caseId = openQuestion.caseId;
    const { id, answer, status, base } = openQuestion;
    const msg = document.querySelector(`#keyQuestions .ae-msg[data-id="${CSS.escape(id)}"]`);
    send(caseId, "PUT", `/questions/${encodeURIComponent(id)}/answer`, { answer, status, baseAnswer: base }, msg, () => {
      openQuestion = null;
    });
  }

  // Drafts follow the typing, so a state push that re-renders the panel keeps what was typed. Bound
  // on the first open editor rather than at load: this module touches no DOM outside a function.
  let draftsBound = false;
  function bindDraftListeners() {
    if (draftsBound) return;
    draftsBound = true;
    document.addEventListener("input", (e) => {
      const t = e.target;
      if (!openQuestion || !t || !t.classList) return;
      if (t.classList.contains("ae-text") && t.dataset.id === openQuestion.id) openQuestion.answer = t.value;
    });
    document.addEventListener("change", (e) => {
      const t = e.target;
      if (!openQuestion || !t || !t.classList) return;
      if (t.classList.contains("ae-status") && t.dataset.id === openQuestion.id) openQuestion.status = t.value;
    });
  }

  function analystEditCompare(el) {
    const box = el.closest(".ae-note")?.querySelector(".ae-compare");
    if (!box) return;
    box.hidden = !box.hidden;
    el.textContent = box.hidden ? "Compare" : "Hide comparison";
  }

  function analystEditDecide(el) {
    const caseId = caseIdNow();
    if (!caseId) return;
    const { kind, id, decision } = el.dataset;
    const ai = el.dataset.aiText ?? "";
    const msg = document.createElement("span");
    msg.className = "ae-msg";
    el.parentElement.appendChild(msg);
    if (kind === "question") {
      send(caseId, "POST", `/questions/${encodeURIComponent(id)}/${decision}`, { aiStatus: el.dataset.aiStatus, aiAnswer: ai }, msg);
    } else if (SECTION_LABEL[id]) {
      send(caseId, "POST", `/analyst-edits/${id}/${decision}`, { aiVersion: ai }, msg);
    }
  }

  // ── Attack Path editor (static markup in dashboard.html, so render() never wipes it) ─────────
  function attackPathRaw() {
    return DfirState.lastState()?.attackerPath || "";
  }

  function editAttackPath() {
    const ta = document.getElementById("attackPathText");
    const wrap = document.getElementById("attackPathEditWrap");
    if (!ta || !wrap) return;
    ta.value = attackPathRaw();
    ta.dataset.base = ta.value;
    document.getElementById("attackerPath").style.display = "none";
    wrap.style.display = "";
    ta.focus();
  }

  function closeAttackPathEditor() {
    document.getElementById("attackerPath").style.display = "";
    document.getElementById("attackPathEditWrap").style.display = "none";
  }

  function saveAttackPath() {
    const caseId = caseIdNow();
    const ta = document.getElementById("attackPathText");
    if (!caseId || !ta) return;
    const msg = document.getElementById("saveAttackPathMsg");
    send(caseId, "PUT", "/attack-path", { attackerPath: ta.value, baseText: ta.dataset.base ?? "" }, msg, closeAttackPathEditor);
  }

  window.sectionEditNoteHtml = sectionEditNoteHtml;
  window.questionEditNoteHtml = questionEditNoteHtml;
  window.questionEditHtml = questionEditHtml;
  window.questionEditorOpen = questionEditorOpen;
  window.editQuestionAnswer = editQuestionAnswer;
  window.cancelQuestionAnswer = cancelQuestionAnswer;
  window.saveQuestionAnswer = saveQuestionAnswer;
  window.analystEditCompare = analystEditCompare;
  window.analystEditDecide = analystEditDecide;
  window.editAttackPath = editAttackPath;
  window.saveAttackPath = saveAttackPath;
  window.cancelAttackPath = closeAttackPathEditor;
})();
