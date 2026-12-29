// Finding assignment + workflow status (#87) — the per-finding analyst owner and triage state,
// server-backed so it survives synthesis (#415 tier 3).
//
// SPLIT OUT OF A BANNER THAT HELD TWO FEATURES. The "Finding assignment" comment heads 211 lines,
// of which the last 152 are Pinned Findings (#220) — a separate feature with its own state, its own
// drag handling and its own panel. The cohesion check reported clusters of 7 and 10 and it was
// right; they are two modules, not one.
//
// IIFE-WRAPPED BECAUSE IT OWNS STATE: the findingId → { assignee, status } map and the status
// label table.
//
// NO INITIALIZER: the per-finding controls are built by findingWorkflowControls() as the cards are
// rendered, which is where they have to be.
(function () {
  // ── Finding assignment + workflow status (#87) ──────────────────────────────────────────
  // Per-finding analyst owner + triage state, server-backed (state/finding-workflow.json) so it
  // survives synthesis. workflowByFinding maps findingId -> { assignee, status }. Merged onto the
  // finding cards; changes PATCH the server and the finding_workflow_changed WS syncs other clients.
  let workflowByFinding = new Map();
  const FINDING_WF_STATUS_LABELS = {
    new: "New",
    in_progress: "In progress",
    in_review: "In review",
    resolved: "Resolved",
  };
  // #2900: is `caseId` still the case on screen? Fails open when there is no #caseId to read.
  function workflowOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  // #2900: finding ids recur across cases, so a load for another case drops the previous case's
  // assignees and statuses at once (this case's state render reads the cleared map).
  let workflowCase = null;
  let workflowSeq = 0;
  let workflowGen = 0; // #2929: a PATCH answer paints only in the generation it was sent in (owner change / cancel)
  // #2915: a cancelled or failed case load drops the map too (no render — the view the cancel left is
  // not redrawn); the next open — the same case included — reads it again.
  // #2940: another case opening does the same at the switch (this loader may never run for it).
  function onWorkflowReset(caseId) {
    if (caseId !== null && caseId === workflowCase) return;
    workflowSeq++;
    workflowGen++;
    workflowCase = caseId;
    workflowByFinding = new Map();
    workflowLoaded = null;
    closeAssigneePicker(false);
  }
  // #3219: which case the map was last LOADED for — "no status" means untriaged only once it has.
  let workflowLoaded = null;
  function loadFindingWorkflow(caseId) {
    if (!workflowOnScreen(caseId)) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onWorkflowReset);
    if (workflowCase !== caseId) {
      // #3219: the FIRST load of a session has no earlier case to fence off, and bumping the
      // generation then would silently drop edits the analyst made before it ran.
      if (workflowCase !== null) workflowGen++;
      workflowCase = caseId;
      workflowByFinding = new Map();
      workflowLoaded = null;
      closeAssigneePicker(false);
    }
    const seq = ++workflowSeq;
    fetch(`/cases/${caseId}/finding-workflow`)
      .then((r) => (r.ok ? r.json() : null))
      .then((list) => {
        if (seq !== workflowSeq || !workflowOnScreen(caseId)) return;
        // #3219: a refused or malformed answer is not "nothing is triaged" — keep what is known and
        // leave the case unloaded, so `u` does not treat every finding as untriaged.
        if (!Array.isArray(list)) return;
        workflowByFinding = new Map();
        list.forEach((r) => {
          if (r && r.findingId) workflowByFinding.set(String(r.findingId), r);
        });
        workflowLoaded = caseId;
        if (DfirState.lastState()) typeof renderSoon === "function" ? renderSoon() : render(DfirState.lastState()); // refresh the inline assignee/status controls
      })
      .catch(() => {});
  }
  // The assignee + status controls shown on each finding card — icon action buttons matching the
  // comment/tag/pin/FP set. Status is a colour-coded icon with the native <select> overlaid on top
  // (so a click opens the real dropdown); Assign is a person icon that also shows the owner's name.
  function findingWorkflowControls(fid) {
    const wf = workflowByFinding.get(String(fid)) || {};
    const status = wf.status || "";
    const opts = [
      ["", "— status —"],
      ["new", "New"],
      ["in_progress", "In progress"],
      ["in_review", "In review"],
      ["resolved", "Resolved"],
    ]
      .map(
        ([v, l]) =>
          `<option value="${v}"${v === status ? " selected" : ""}>${l}</option>`,
      )
      .join("");
    const statusLabel = status ? FINDING_WF_STATUS_LABELS[status] : "None";
    const assignee = (wf.assignee || "").trim();
    const statusCtl =
      `<span class="fwf-status-wrap" title="Workflow status: ${escAttr(statusLabel)}">` +
      `<span class="fwf-btn fwf-status-btn${status ? " fwf-" + status : ""}" aria-hidden="true">${ICON_FLOW}</span>` +
      `<select class="fwf-status" data-fwf="${escAttr(String(fid))}" aria-label="Workflow status">${opts}</select>` +
      `</span>`;
    // Assigned → a compact initials chip (full name in the tooltip) so it stays one icon-button wide;
    // unassigned → the plain person icon. Keeps all the row actions on a single line.
    const assignCtl =
      `<button type="button" class="fwf-btn fwf-assignee${assignee ? " assigned" : ""}" data-fwf="${escAttr(String(fid))}" ` +
      `title="${assignee ? "Assigned to " + escAttr(assignee) + " — click to change" : "Assign this finding to an analyst"}">` +
      `${assignee ? `<span class="fwf-initials">${esc(_workflowInitials(assignee))}</span>` : ICON_USER}</button>`;
    return `<span class="finding-workflow">${statusCtl}${assignCtl}</span>`;
  }
  // #3229: per-finding request sequence, so an answer for an older edit of a finding never
  // overwrites a newer one — the shape patchFindingOutcome uses.
  // #3219: per finding AND field — a newer assignee edit must not hide a failed status save.
  const patchSeq = new Map();
  const seqKey = (key, patch) => `${key}\u0000${"assignee" in patch ? "assignee" : "status"}`;
  const bumpSeq = (k) => {
    const seq = (patchSeq.get(k) || 0) + 1;
    patchSeq.set(k, seq);
    return seq;
  };

  // #3219: ONE write queue for every workflow PATCH — a single edit, a keyboard key, a bulk run —
  // in the order the analyst acted. The server serialises writes as they ARRIVE, so without this a
  // bulk run still working through its list would reach a finding after the analyst had changed it
  // by hand, and the older choice would win on disk. An idle queue runs the write at once.
  let writeTail = Promise.resolve();
  let writesQueued = 0;
  function enqueueWrite(task) {
    const safe = () => {
      try {
        return Promise.resolve(task()).catch(() => {});
      } catch {
        return Promise.resolve();
      }
    };
    writesQueued++;
    const run = writesQueued === 1 ? safe() : writeTail.then(safe);
    writeTail = run.then(() => {
      writesQueued--;
    });
    return run;
  }
  // #3295: the same queue for a writer outside this file (the Now cockpit's assign), which writes
  // the same store by its own route. enqueueWrite swallows a failure so one bad write cannot stall
  // the rest; this wrapper hands the task's own result or error back to its caller once it has run.
  function queueFindingWorkflowWrite(task) {
    let outcome = null;
    const run = () => {
      try {
        return Promise.resolve(task()).then(
          (value) => {
            outcome = { value };
          },
          (error) => {
            outcome = { error };
          },
        );
      } catch (error) {
        outcome = { error };
        return undefined;
      }
    };
    return enqueueWrite(run).then(() => {
      if (!outcome) throw new Error("the queued write did not run");
      if ("error" in outcome) throw outcome.error;
      return outcome.value;
    });
  }

  // One PATCH, answered as { ok, record } or { ok: false, why }. { record: null } is a SUCCESSFUL
  // delete (the server drops a record whose assignee and status are both empty); an answer with no
  // `record` at all is a failure.
  function sendWorkflowPatch(caseId, key, patch) {
    return fetch(`/cases/${caseId}/findings/${encodeURIComponent(key)}/workflow`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...patch, updatedBy: investigatorName() }),
    })
      .then((r) =>
        r
          .json()
          .catch(() => null)
          .then((data) =>
            r.ok && data && "record" in data
              ? { ok: true, record: data.record }
              : { ok: false, why: (data && data.error) || `server returned ${r.status}` },
          ),
      )
      .catch((err) => ({ ok: false, why: (err && err.message) || "network error" }));
  }
  function applyRecord(key, record) {
    if (record) workflowByFinding.set(key, record);
    else workflowByFinding.delete(key);
  }
  const caseNow = () => {
    const el = document.getElementById("caseId");
    return el && typeof el.value === "string" ? el.value.trim() : "";
  };

  // PATCH one field of one finding.
  //
  // #3229: the status <select> shows the new value the instant it is chosen. A refused or failed
  // save re-renders from the last SAVED map (reverting the control) and says why in an error toast.
  function patchFindingWorkflow(fid, patch, bound) {
    const caseId = bound ? bound.caseId : caseNow();
    if (!caseId || !fid) return;
    const gen = bound ? bound.gen : workflowGen;
    const key = String(fid);
    const sk = seqKey(key, patch);
    const seq = bumpSeq(sk);
    const caseGone = () => gen !== workflowGen || !workflowOnScreen(caseId);
    const field = "assignee" in patch ? "assignee" : "status";
    enqueueWrite(() => {
      if (caseGone()) return null; // the analyst left the case while this waited its turn
      return sendWorkflowPatch(caseId, key, patch).then((res) => {
        if (caseGone()) return;
        // Writes answer in the order they were made, so a saved record is always the newest one.
        if (res.ok) applyRecord(key, res.record);
        else if (patchSeq.get(sk) !== seq) return; // a newer edit of this field supersedes the failure
        if (DfirState.lastState()) render(DfirState.lastState());
        if (!res.ok && typeof showToast === "function")
          showToast(`Finding ${field} not saved: ${res.why}`, "error");
      });
    });
  }
  function setFindingWorkflowStatus(fid, value) {
    patchFindingWorkflow(fid, { status: value || "" });
  }

  // #3219: bulk status / assignee — the existing single-finding PATCH, once per finding, through
  // the write queue (no batch route, the way bulk mark-false-positive has none). Every finding is
  // queued at the moment the analyst acts. A case switch stops the run: the rest are skipped, and
  // nothing is painted or said. One render and one toast at the end, naming each failure.
  const BULK_FAIL_NAMES = 5;
  function bulkLabel(patch, n) {
    const what = `${n} finding${n === 1 ? "" : "s"}`;
    if ("assignee" in patch)
      return patch.assignee ? `Assigned ${what} to ${patch.assignee}` : `Unassigned ${what}`;
    return patch.status
      ? `Set ${what} to ${FINDING_WF_STATUS_LABELS[patch.status] || patch.status}`
      : `Cleared the status of ${what}`;
  }
  function bulkReport(patch, ids, result) {
    if (typeof showToast !== "function") return;
    if (!result.failed.length) {
      showToast(bulkLabel(patch, result.done));
      return;
    }
    const names = result.failed.slice(0, BULK_FAIL_NAMES).map((f) => `${f.id} (${f.why})`);
    const more = result.failed.length - names.length;
    showToast(
      `${bulkLabel(patch, ids.length)}: saved ${result.done} of ${ids.length} — ` +
        `${result.failed.length} failed: ${names.join(", ")}${more > 0 ? ` and ${more} more` : ""}`,
      "error",
    );
  }
  function bulkSetFindingWorkflow(ids, patch, bound) {
    const caseId = bound ? bound.caseId : caseNow();
    const gen = bound ? bound.gen : workflowGen;
    const list = [...new Set((ids || []).map(String))].filter(Boolean);
    const result = { done: 0, failed: [], skipped: 0 };
    if (!caseId || !list.length) return Promise.resolve(result);
    const caseGone = () => gen !== workflowGen || !workflowOnScreen(caseId);
    const runs = list.map((key) => {
      bumpSeq(seqKey(key, patch));
      return enqueueWrite(() => {
        if (caseGone()) {
          result.skipped++;
          return null;
        }
        return sendWorkflowPatch(caseId, key, patch).then((res) => {
          if (caseGone()) return;
          if (!res.ok) {
            result.failed.push({ id: key, why: res.why });
            return;
          }
          result.done++;
          applyRecord(key, res.record);
        });
      });
    });
    return Promise.all(runs).then(() => {
      if (caseGone()) return result;
      if (DfirState.lastState()) render(DfirState.lastState());
      bulkReport(patch, list, result);
      return result;
    });
  }

  // ── Assignee picker (#3219) ─────────────────────────────────────────────────────────────
  // A small popover: a text input backed by a <datalist> of the names already on the case, so one
  // analyst stops turning up under three spellings. Free text is still allowed. It is bound to the
  // case and finding(s) it was opened for — a save after a case switch writes nothing.
  const MAX_ASSIGNEE_LENGTH = 120; // the server's cap (companion/src/analysis/findingWorkflow.ts)
  function knownFindingAssignees() {
    const seen = new Map(); // lower-case -> first spelling seen
    const add = (s) => {
      const v = typeof s === "string" ? s.trim() : "";
      if (!v || v.length > MAX_ASSIGNEE_LENGTH) return;
      const k = v.toLowerCase();
      if (!seen.has(k)) seen.set(k, v);
    };
    workflowByFinding.forEach((r) => add(r && r.assignee));
    workflowByFinding.forEach((r) => add(r && r.updatedBy));
    if (typeof eachCommentList === "function")
      eachCommentList((list) => (list || []).forEach((c) => add(c && c.author)));
    if (typeof investigatorName === "function") add(investigatorName());
    return [...seen.values()].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
  }
  // A typed name that matches a known one apart from case becomes the known spelling.
  function resolveAssignee(raw, known) {
    const v = String(raw || "").trim().slice(0, MAX_ASSIGNEE_LENGTH);
    if (!v) return "";
    const hit = known.find((k) => k.toLowerCase() === v.toLowerCase());
    return hit || v;
  }

  let picker = null; // { root, input, hint, ctx, known }
  function findingAssigneePickerOpen() {
    return picker !== null;
  }
  function onPickerOutside(e) {
    if (picker && !picker.root.contains(e.target)) closeAssigneePicker(false);
  }
  // #3295: the box sits at a fixed screen position, so any scroll outside it (the page or a panel —
  // caught in the capture phase, as scroll does not bubble) or a resize would leave it floating away
  // from the finding it edits. Close it without saving, as an outside click does.
  function onPickerResize() {
    if (picker) closeAssigneePicker(false);
  }
  function setPickerFollowers(on) {
    const method = on ? "addEventListener" : "removeEventListener";
    document[method]("mousedown", onPickerOutside, true);
    document[method]("scroll", onPickerOutside, true);
    if (typeof window[method] === "function") window[method]("resize", onPickerResize);
  }
  function closeAssigneePicker(restoreFocus) {
    if (!picker) return;
    const { root, ctx } = picker;
    picker = null;
    setPickerFollowers(false);
    root.remove();
    if (!restoreFocus || !ctx.fid || typeof document.querySelector !== "function") return;
    const sel = `.fwf-assignee[data-fwf="${typeof CSS !== "undefined" && CSS.escape ? CSS.escape(ctx.fid) : ctx.fid}"]`;
    const btn = document.querySelector(sel); // looked up again: a render may have replaced it
    if (btn && typeof btn.focus === "function") btn.focus();
  }
  function commitPicker(value) {
    if (!picker) return;
    const { ctx } = picker;
    if (ctx.gen !== workflowGen || !workflowOnScreen(ctx.caseId)) {
      closeAssigneePicker(false); // opened for a case the analyst has left — write nothing
      return;
    }
    closeAssigneePicker(true);
    const bound = { caseId: ctx.caseId, gen: ctx.gen };
    if (ctx.ids) bulkSetFindingWorkflow(ctx.ids, { assignee: value }, bound);
    else patchFindingWorkflow(ctx.fid, { assignee: value }, bound);
  }
  function savePicker() {
    if (!picker) return;
    const value = resolveAssignee(picker.input.value, picker.known);
    if (!value && picker.ctx.ids) {
      picker.hint.textContent = "Type a name, or press Unassign to clear everyone selected.";
      picker.hint.hidden = false;
      return;
    }
    commitPicker(value);
  }
  function pickerEl(tag, props) {
    const el = document.createElement(tag);
    Object.entries(props || {}).forEach(([k, v]) => {
      if (k === "text") el.textContent = v;
      else if (k === "className" || k === "type" || k === "value") el[k] = v;
      else el.setAttribute(k, v);
    });
    return el;
  }
  function pickerButton(label, onClick, title) {
    const b = pickerEl("button", { type: "button", text: label, title });
    b.addEventListener("click", onClick);
    return b;
  }
  function placePicker(root, anchor) {
    const r = anchor && typeof anchor.getBoundingClientRect === "function" ? anchor.getBoundingClientRect() : null;
    const width = 280;
    const vw = typeof innerWidth === "number" ? innerWidth : 1024;
    const vh = typeof innerHeight === "number" ? innerHeight : 768;
    const left = r ? Math.max(8, Math.min(r.left, vw - width - 8)) : Math.max(8, (vw - width) / 2);
    const top = r ? (r.bottom + 160 > vh ? Math.max(8, r.top - 160) : r.bottom + 4) : vh / 3;
    root.style.left = `${Math.round(left)}px`;
    root.style.top = `${Math.round(top)}px`;
  }
  function openAssigneePicker(ctx, anchor) {
    closeAssigneePicker(false);
    const known = knownFindingAssignees();
    const root = pickerEl("div", { id: "fwfAssignPop", className: "fwf-assign-pop", role: "dialog", "aria-label": ctx.heading });
    const head = pickerEl("div", { className: "fwf-assign-head", text: ctx.heading });
    const datalist = pickerEl("datalist", { id: "fwfAssigneeList" });
    known.forEach((name) => datalist.appendChild(pickerEl("option", { value: name })));
    const input = pickerEl("input", {
      type: "text",
      value: ctx.initial || "",
      list: "fwfAssigneeList",
      maxlength: String(MAX_ASSIGNEE_LENGTH),
      autocomplete: "off",
      placeholder: known.length ? "Pick a name or type a new one" : "Name or email",
      "aria-label": "Assignee",
    });
    const hint = pickerEl("div", { className: "fwf-assign-hint" });
    hint.hidden = true;
    const row = pickerEl("div", { className: "fwf-assign-actions" });
    row.appendChild(pickerButton("Save", savePicker, "Assign (Enter)"));
    row.appendChild(pickerButton("Unassign", () => commitPicker(""), "Clear the assignee"));
    row.appendChild(pickerButton("Cancel", () => closeAssigneePicker(true), "Close without saving (Esc)"));
    [head, input, datalist, hint, row].forEach((c) => root.appendChild(c));
    // Enter saves and Esc cancels from the input; Esc also cancels from the buttons. The input
    // stops the event, so the root never sees it twice and the page's shortcuts never see it.
    input.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== "Escape") return;
      e.stopPropagation();
      if (e.key === "Escape") {
        e.preventDefault();
        closeAssigneePicker(true);
        return;
      }
      // Enter on a highlighted suggestion fills the input as the key's DEFAULT action, so the save
      // waits one tick and reads the value after it — never the half-typed prefix.
      const open = picker;
      setTimeout(() => {
        if (picker === open) savePicker();
      }, 0);
    });
    root.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      e.stopPropagation();
      closeAssigneePicker(true);
    });
    document.body.appendChild(root);
    placePicker(root, anchor);
    picker = { root, input, hint, ctx, known };
    input.focus();
    if (typeof input.select === "function") input.select();
    setPickerFollowers(true); // after focus, so focusing the input never closes its own box
  }
  function assignFinding(fid, anchor) {
    const caseId = caseNow();
    if (!caseId || !fid) return;
    const key = String(fid);
    const wf = workflowByFinding.get(key) || {};
    openAssigneePicker({ caseId, gen: workflowGen, fid: key, initial: wf.assignee || "", heading: `Assign finding ${key}` }, anchor);
  }
  function bulkAssignFindings(ids, anchor) {
    const caseId = caseNow();
    const list = [...new Set((ids || []).map(String))].filter(Boolean);
    if (!caseId || !list.length) return;
    const heading = `Assign ${list.length} selected finding${list.length === 1 ? "" : "s"}`;
    openAssigneePicker({ caseId, gen: workflowGen, ids: list, initial: "", heading }, anchor);
  }
  function findingWorkflowStatus(fid) {
    const wf = workflowByFinding.get(String(fid));
    return (wf && wf.status) || "";
  }
  function findingWorkflowLoaded() {
    return workflowLoaded !== null && workflowLoaded === workflowCase && workflowOnScreen(workflowLoaded);
  }

  window.loadFindingWorkflow = loadFindingWorkflow;
  window.findingWorkflowControls = findingWorkflowControls;
  window.setFindingWorkflowStatus = setFindingWorkflowStatus;
  window.assignFinding = assignFinding;
  window.bulkAssignFindings = bulkAssignFindings;
  window.bulkSetFindingWorkflow = bulkSetFindingWorkflow;
  window.knownFindingAssignees = knownFindingAssignees;
  window.findingWorkflowStatus = findingWorkflowStatus;
  window.findingWorkflowLoaded = findingWorkflowLoaded;
  window.findingAssigneePickerOpen = findingAssigneePickerOpen;
  window.queueFindingWorkflowWrite = queueFindingWorkflowWrite;
})();
