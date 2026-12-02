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
  }
  function loadFindingWorkflow(caseId) {
    if (!workflowOnScreen(caseId)) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onWorkflowReset);
    if (workflowCase !== caseId) {
      workflowGen++;
      workflowCase = caseId;
      workflowByFinding = new Map();
    }
    const seq = ++workflowSeq;
    fetch(`/cases/${caseId}/finding-workflow`)
      .then((r) => r.json())
      .then((list) => {
        if (seq !== workflowSeq || !workflowOnScreen(caseId)) return;
        workflowByFinding = new Map();
        (Array.isArray(list) ? list : []).forEach((r) => {
          if (r && r.findingId) workflowByFinding.set(String(r.findingId), r);
        });
        if (DfirState.lastState()) render(DfirState.lastState()); // refresh the inline assignee/status controls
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
  // #3229: per-finding request sequence, so two quick edits answering out of order cannot let the
  // older answer revert (or overwrite) the newer one — the shape patchFindingOutcome uses.
  const patchSeq = new Map();
  // PATCH one field; the server drops the record when both assignee and status become empty.
  //
  // #3229: the status <select> shows the new value the instant it is chosen. A refused or failed
  // save used to leave it there, looking saved; it now re-renders from the last SAVED map
  // (reverting the control) and says why in an error toast.
  function patchFindingWorkflow(fid, patch) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId || !fid) return;
    const gen = workflowGen;
    const key = String(fid);
    const seq = (patchSeq.get(key) || 0) + 1;
    patchSeq.set(key, seq);
    const stale = () => gen !== workflowGen || !workflowOnScreen(caseId) || patchSeq.get(key) !== seq;
    const field = "assignee" in patch ? "assignee" : "status";
    const revert = (why) => {
      if (stale()) return;
      if (DfirState.lastState()) render(DfirState.lastState());
      if (typeof showToast === "function") showToast(`Finding ${field} not saved: ${why}`, "error");
    };
    fetch(
      `/cases/${caseId}/findings/${encodeURIComponent(key)}/workflow`,
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...patch, updatedBy: investigatorName() }),
      },
    )
      .then((r) =>
        r
          .json()
          .catch(() => null)
          .then((data) => ({ ok: r.ok, status: r.status, data })),
      )
      .then(({ ok, status, data }) => {
        if (!ok || !data || !("record" in data)) {
          revert((data && data.error) || `server returned ${status}`);
          return;
        }
        // Reconcile locally for instant feedback; the WS finding_workflow_changed also arrives.
        if (stale()) return;
        if (data.record) workflowByFinding.set(key, data.record);
        else workflowByFinding.delete(key);
        if (DfirState.lastState()) render(DfirState.lastState());
      })
      .catch((err) => revert((err && err.message) || "network error"));
  }
  function setFindingWorkflowStatus(fid, value) {
    patchFindingWorkflow(fid, { status: value || "" });
  }
  function assignFinding(fid) {
    const wf = workflowByFinding.get(String(fid)) || {};
    const next = window.prompt(
      "Assign this finding to (leave blank to clear):",
      wf.assignee || "",
    );
    if (next === null) return; // cancelled
    patchFindingWorkflow(fid, { assignee: next.trim() });
  }

  window.loadFindingWorkflow = loadFindingWorkflow;
  window.findingWorkflowControls = findingWorkflowControls;
  window.setFindingWorkflowStatus = setFindingWorkflowStatus;
  window.assignFinding = assignFinding;
})();
