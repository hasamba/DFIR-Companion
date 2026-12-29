// Mark-false-positive modal — extracted from dashboard.html (issue #415, tier 3).
//
// Two ranges. fpTarget, the section's only escape, was read by six statements sitting 3,300
// lines away in the page's wiring block: the reason select, the Ask-AI button, the candidate
// list, cancel, the overlay backdrop and confirm. Every one of them is this modal's own
// control. Ownership follows use, so they are its initializer and fpTarget stays private.
//
// The boundary is exact at both ends — the statement before is the TAG modal's wiring and the
// one after is the hunt modal's guard stanza. Taking either would break a neighbour silently.
(function () {
  "use strict";

  // Reason + note capture, deterministic (+ optional AI) "similar items" suggestions,
  // and — for the single-IOC case — an option to promote the value into the global
  // IOC whitelist. Same overlay/modal structural pattern as the tag modal above.
  let fpTarget = null; // { kind, ref, label, findingId?, extraRefs: [{kind, ref, label, findingId?}], onDone? } while the modal is open
  // #2937: each open numbers the modal. An answer for an earlier modal (or from before another case
  // opened / a cancelled load) touches neither the modal open now nor its buttons.
  let fpOpenSeq = 0;
  const fpActionLive = (caseId) =>
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.actionLive === "function"
      ? DfirPanelDefer.actionLive(caseId)
      : () => document.getElementById("caseId").value.trim() === caseId;
  const fpStill = (caseId, seq = fpOpenSeq, live = fpActionLive(caseId)) => () => seq === fpOpenSeq && live();
  // #2940: the case the open modal was opened on. Another case opening (or a cancelled load) closes it
  // at the switch: its references are that case's, and a Save or Ask AI would send them to the new
  // one; its "marking…" line would stay until the next open. A reopen of the same case keeps it.
  let fpModalCase = null;
  function fpOnReset(c) {
    if (fpModalCase === null || c === fpModalCase) return;
    fpOpenSeq++;
    document.getElementById("fpMsg").textContent = "";
    const ask = document.getElementById("fpAskAiBtn");
    ask.disabled = false;
    ask.textContent = "🔎 Ask AI for similar";
    closeFalsePositiveModal();
  }

  // What "find similar items" is asked about: a finding by its id, because two can share a title (#4192).
  const fpAnchor = (t) => ({ kind: t.kind, ref: t.findingId || t.ref });

  // `findingId` goes with a finding: the server keeps it on the mark when a rule wrote that finding.
  function openFalsePositiveModal(kind, ref, label, extraRefs, onDone, findingId) {
    fpOpenSeq++;
    document.getElementById("fpConfirmBtn").disabled = false; // #3233: an earlier modal's save no longer holds it
    fpModalCase = document.getElementById("caseId").value.trim();
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function") DfirPanelDefer.onReset(fpOnReset);
    const ask = document.getElementById("fpAskAiBtn");
    ask.disabled = false; // an earlier modal's Ask AI no longer frees it
    ask.textContent = "🔎 Ask AI for similar";
    fpTarget = {
      kind,
      ref,
      label,
      findingId: kind === "finding" ? findingId : undefined,
      extraRefs: extraRefs || [],
      onDone: onDone || null,
    };
    document.getElementById("fpReason").value = "known-good-tool";
    document.getElementById("fpNote").value = "";
    document.getElementById("fpNoteRequired").style.display = "none";
    // Bulk marks (extraRefs non-empty) skip the whitelist-promotion checkbox — the batch route
    // has no per-item addToWhitelist support (only the single-item route does); see the Confirm
    // handler below.
    document.getElementById("fpWhitelistRow").style.display =
      kind === "ioc" && !fpTarget.extraRefs.length ? "" : "none";
    document.getElementById("fpAddToWhitelist").checked = false;
    document.getElementById("fpMsg").textContent = "";
    document.getElementById("fpCandidates").innerHTML = "";
    document.getElementById("fpAskAiBtn").style.display = "none";
    document.getElementById("fpOverlay").classList.add("open");
    if (kind === "event" || kind === "finding") {
      document.getElementById("fpCandidates").innerHTML =
        "loading similar items…";
      const caseId = document.getElementById("caseId").value.trim(), still = fpStill(caseId);
      fetch(`/cases/${caseId}/false-positive/suggest`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(fpAnchor(fpTarget)),
      })
        .then(async (r) => {
          const d = await r.json();
          if (still() && !fpHeld(r.status, d)) renderFpCandidates(d);
        })
        .catch(() => {
          if (still()) document.getElementById("fpCandidates").innerHTML = "";
        });
      document.getElementById("fpAskAiBtn").style.display =
        typeof isFpAiConfigured === "function" && isFpAiConfigured()
          ? "inline-block"
          : "none";
    }
  }

  // A Presidio hold waits for the analyst — it is not a failure (#1782). Shows the hold in the
  // candidate list instead of an empty "No similar items found."
  function fpHeld(status, data) {
    if (typeof presidioHold !== "function" || !presidioHold(status, data)) return false;
    document.getElementById("fpCandidates").innerHTML =
      `<div data-safe-style="color:var(--text-muted);font-size:12px">${esc(presidioHoldText("Similar-item search"))}</div>`;
    return true;
  }

  // One muted line under the list saying how the "Ask AI for similar" pass went. Without it an AI
  // that could not run (no provider, AI off for the case, a failed request) redrew the same list and
  // the button looked like it only refreshed.
  function fpAiNoteHtml(note) {
    return note
      ? `<div class="fp-ai-note" data-safe-style="color:var(--text-muted);font-size:12px;margin-top:4px">${esc(note)}</div>`
      : "";
  }

  function fpAiNote(data) {
    if (data && data.aiUnavailable)
      return "AI is off — no AI provider is configured, so Ask AI cannot search. Turn AI on in Settings to use it.";
    const list = (data && data.candidates) || [];
    const fromAi = list.filter((c) => (c.reasons || []).includes("suggested by AI"));
    return fromAi.length ? "" : "AI found no other similar items.";
  }

  // Two similar findings can have one title (#4212), so each says which act it is about: its id, and the
  // time, host and account of its loaded rows. With no loaded row it says the id and the day only.
  const FP_FACT_VALUES = 3;
  const FP_FACT_LENGTH = 120;
  const FP_NOT_ACCOUNTS = new Set(["network", "host", "process", "file"]);

  function fpAccount(e) {
    const { actor, account } = e.canonical || {};
    const named = actor && !FP_NOT_ACCOUNTS.has(actor.kind) ? actor.name : "";
    const sid = account && /^S-1-/i.test(account.id || "") ? account.id : "";
    return named || e.callerName || (account && account.name) || sid || "";
  }

  function fpListed(label, values) {
    const distinct = new Map();
    for (const v of values.map((x) => String(x || "").trim()).filter(Boolean))
      if (!distinct.has(v.toLowerCase())) distinct.set(v.toLowerCase(), v);
    if (!distinct.size) return `${label} not recorded`;
    const shown = [...distinct.values()].slice(0, FP_FACT_VALUES);
    const more = distinct.size - shown.length;
    const cut = shown.map((v) => (v.length > FP_FACT_LENGTH ? `${v.slice(0, FP_FACT_LENGTH)}…` : v));
    return `${label} ${[...cut, ...(more ? [`${more} more`] : [])].join(", ")}`;
  }

  // A time with no zone is UTC, as on the server.
  function fpUtc(timestamp) {
    const t = String(timestamp || "").trim();
    const at = Date.parse(/^\d{4}-\d{2}-\d{2}[T ][\d:.]+$/.test(t) ? `${t.replace(" ", "T")}Z` : t);
    return Number.isNaN(at) ? "" : new Date(at).toISOString().slice(0, 16).replace("T", " ");
  }

  function fpFindingFacts(id, finding, rows) {
    if (!rows.length) return [id, fpUtc(finding && finding.firstSeen).slice(0, 10)].filter(Boolean).join(" · ");
    const times = rows.map((e) => fpUtc(e.timestamp)).filter(Boolean).sort();
    const [first, last] = [times[0], times[times.length - 1]];
    const cited = ((finding && finding.relatedEventIds) || []).length;
    return [
      id,
      first ? `${first === last ? first : `${first} to ${last}`} UTC` : "",
      fpListed("host", rows.map((e) => e.asset)),
      fpListed("account", rows.map(fpAccount)),
      cited > rows.length ? `${rows.length} of ${cited} events loaded` : "",
    ].filter(Boolean).join(" · ");
  }

  /** Candidate finding id -> its line. Read from the loaded state: the server does not read the timeline for this. */
  function fpFactsById(list) {
    const ids = new Set(list.filter((c) => c.kind === "finding").map((c) => c.id));
    if (!ids.size) return new Map();
    const state = (typeof DfirState !== "undefined" && DfirState.lastState()) || {};
    const findings = new Map((state.findings || []).filter((f) => ids.has(f.id)).map((f) => [f.id, f]));
    const rows = new Map([...ids].map((id) => [id, []]));
    const citedBy = new Map();
    for (const f of findings.values())
      for (const eid of f.relatedEventIds || []) citedBy.set(eid, [...(citedBy.get(eid) || []), f.id]);
    for (const e of state.forensicTimeline || [])
      for (const id of new Set([...(e.relatedFindingIds || []), ...(citedBy.get(e.id) || [])]))
        if (rows.has(id)) rows.get(id).push(e);
    return new Map([...rows].map(([id, own]) => [id, fpFindingFacts(id, findings.get(id), own)]));
  }

  // Never part of the label: a ticked item is saved with its label as the title the mark matches on.
  function fpFactsHtml(facts) {
    return facts
      ? `<span class="fp-candidate-facts" data-safe-style="display:block;color:var(--text-muted);font-size:11px;margin-left:22px">${esc(facts)}</span>`
      : "";
  }

  // `aiNote` is set only by the Ask-AI pass; the first, deterministic list carries none.
  function renderFpCandidates(data, aiNote) {
    const list = (data && data.candidates) || [];
    const el = document.getElementById("fpCandidates");
    if (!list.length) {
      el.innerHTML =
        "<div data-safe-style='color:var(--text-muted);font-size:12px'>No similar items found.</div>" +
        fpAiNoteHtml(aiNote);
      return;
    }
    const facts = fpFactsById(list);
    el.innerHTML =
      "<div data-safe-style='color:var(--text-muted);font-size:12px;margin-bottom:4px'>Also mark as false positive:</div>" +
      `<label data-safe-style="display:block;font-weight:600"><input type="checkbox" id="fpCandidatesSelectAll"> Select all (${list.length})</label>` +
      list
        .map(
          (c) =>
            `<label data-safe-style="display:block"><input type="checkbox" class="fp-candidate" value="${escAttr(c.id)}" data-kind="${escAttr(c.kind)}" data-label="${escAttr(c.label)}"> ${esc(c.label)} <span data-safe-style="color:var(--text-muted);font-size:11px">(${esc((c.reasons || []).join(", "))})</span>${fpFactsHtml(c.kind === "finding" && facts.get(c.id))}</label>`,
        )
        .join("") +
      fpAiNoteHtml(aiNote);
  }

  // A failed AI pass keeps the deterministic list already on screen — boxes the analyst ticked stay
  // ticked, so the note is appended, never a rewrite of the list — and adds the reason under it.
  function showFpAiFailure(message) {
    const el = document.getElementById("fpCandidates");
    const prior = el.querySelector ? el.querySelector(".fp-ai-note") : null;
    if (prior) prior.remove();
    const html = fpAiNoteHtml(`AI search failed: ${message}`);
    if (el.insertAdjacentHTML) el.insertAdjacentHTML("beforeend", html);
    else el.innerHTML += html;
  }

  function closeFalsePositiveModal() {
    fpOpenSeq++; // #3233: a preview or save answer for the modal being closed touches nothing
    document.getElementById("fpConfirmBtn").disabled = false; // the next open starts usable
    if (typeof fpPreviewCancel === "function") fpPreviewCancel(); // its open preview saves nothing
    fpTarget = null;
    fpModalCase = null;
    document.getElementById("fpOverlay").classList.remove("open");
  }

  // Six controls, all binding to markup that does not exist when a <head> script runs.
  function initFalsePositiveModal() {
    document.getElementById("fpReason").addEventListener("change", (e) => {
      document.getElementById("fpNoteRequired").style.display =
        e.target.value === "other" ? "inline" : "none";
    });
    document
      .getElementById("fpAskAiBtn")
      .addEventListener("click", async () => {
        if (!fpTarget) return;
        const btn = document.getElementById("fpAskAiBtn");
        btn.disabled = true;
        btn.textContent = "asking…";
        const caseId = document.getElementById("caseId").value.trim(), still = fpStill(caseId);
        try {
          const r = await fetch(`/cases/${caseId}/false-positive/suggest`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ ...fpAnchor(fpTarget), ai: true }),
          });
          const d = await r.json().catch(() => ({}));
          if (!still() || fpHeld(r.status, d)) return;
          if (!r.ok) showFpAiFailure((d && d.error) || `HTTP ${r.status}`);
          else renderFpCandidates(d, fpAiNote(d));
        } catch (err) {
          if (still()) showFpAiFailure((err && err.message) || "request failed");
        } finally {
          if (still()) (btn.disabled = false), (btn.textContent = "🔎 Ask AI for similar");
        }
      });
    // Select-all for the AI/deterministic candidate list (re-rendered on open + "Ask AI for
    // more", so this listener is delegated on the static container rather than re-bound per render).
    document.getElementById("fpCandidates").addEventListener("change", (e) => {
      const candidates = [...document.querySelectorAll(".fp-candidate")];
      if (e.target.id === "fpCandidatesSelectAll") {
        candidates.forEach((cb) => {
          cb.checked = e.target.checked;
        });
        return;
      }
      if (e.target.classList.contains("fp-candidate")) {
        const sa = document.getElementById("fpCandidatesSelectAll");
        if (sa) {
          sa.checked = candidates.every((cb) => cb.checked);
          sa.indeterminate = candidates.some((cb) => cb.checked) && !sa.checked;
        }
      }
    });
    document
      .getElementById("fpCancelBtn")
      .addEventListener("click", closeFalsePositiveModal);
    document.getElementById("fpOverlay").addEventListener("click", (e) => {
      if (e.target.id === "fpOverlay") closeFalsePositiveModal();
    });
    document
      .getElementById("fpConfirmBtn")
      .addEventListener("click", async () => {
        if (!fpTarget) return;
        const reason = document.getElementById("fpReason").value;
        const note = document.getElementById("fpNote").value.trim();
        if (reason === "other" && !note) {
          document.getElementById("fpMsg").textContent =
            "a note is required for 'Other'";
          return;
        }
        const checked = [
          ...document.querySelectorAll(".fp-candidate:checked"),
        ].map((cb) => ({
          kind: cb.dataset.kind,
          // A finding's marker is matched by TITLE (#3032); its id says which of two equal titles (#4192).
          ref: cb.dataset.kind === "finding" && cb.dataset.label ? cb.dataset.label : cb.value,
          label: cb.dataset.label,
          findingId: cb.dataset.kind === "finding" ? cb.value : undefined,
        }));
        const items = [
          { kind: fpTarget.kind, ref: fpTarget.ref, label: fpTarget.label, findingId: fpTarget.findingId },
          ...fpTarget.extraRefs,
          ...checked,
        ];
        // The batch route (items.length > 1) has no per-item addToWhitelist support — only the
        // single-item /false-positive route does — so whitelist promotion is offered (and honored)
        // only for a true single-item mark of an IOC; see openFalsePositiveModal's fpWhitelistRow
        // visibility rule above.
        const addToWhitelist =
          fpTarget.kind === "ioc" &&
          !fpTarget.extraRefs.length &&
          document.getElementById("fpAddToWhitelist").checked;
        const caseId = document.getElementById("caseId").value.trim();
        const onDone = fpTarget.onDone, seq = fpOpenSeq, live = fpActionLive(caseId);
        // #3233: show what the mark changes first. The preview gets the exact items, reason and note the
        // save sends below (one combined preview for a bulk mark); Cancel there saves nothing.
        const markedBy = investigatorName();
        // Confirm stays disabled from the preview until the save answers, so one selection saves once.
        const confirmBtn = document.getElementById("fpConfirmBtn");
        if (confirmBtn.disabled) return;
        confirmBtn.disabled = true;
        const release = () => { if (seq === fpOpenSeq) confirmBtn.disabled = false; };
        let ok = false;
        try {
          ok = await fpPreviewConfirm(caseId, { items, reason, note, markedBy },
            `${items.length} item${items.length === 1 ? "" : "s"} will be marked false positive. This also changes:`);
        } catch (_err) {
          ok = false;
        }
        if (!ok || seq !== fpOpenSeq || !live()) return release(); // cancelled, or the modal/case moved on
        const fpg = typeof falsePositiveGen === "function" ? falsePositiveGen() : undefined; // #2933
        document.getElementById("fpMsg").textContent =
          `marking ${items.length} false positive…`;
        try {
          let markers;
          if (items.length === 1) {
            const r = await fetch(`/cases/${caseId}/false-positive`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                ...items[0],
                reason,
                note,
                addToWhitelist,
                // Without it the server stamps the marker and its log entry "anonymous" (#2466).
                markedBy,
              }),
            });
            if (!r.ok) throw new Error("HTTP " + r.status);
            markers = await r.json();
          } else {
            const r = await fetch(`/cases/${caseId}/false-positive/batch`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ items, reason, note, markedBy }),
            });
            if (!r.ok) throw new Error("HTTP " + r.status);
            markers = await r.json();
          }
          commitFalsePositives(caseId, markers, fpg);
          if (!live()) return; // #2937: another case opened, or the load was cancelled
          if (seq === fpOpenSeq) closeFalsePositiveModal(); // never a modal opened after this Save
          if (onDone) onDone();
          document.getElementById("status").textContent =
            "marked false positive — conclusions out of date (see AI status)";
        } catch (err) {
          if (seq === fpOpenSeq && live()) document.getElementById("fpMsg").textContent = `error: ${err.message}`;
        } finally {
          release();
        }
      });
  }

  window.initFalsePositiveModal = initFalsePositiveModal;
  window.openFalsePositiveModal = openFalsePositiveModal;
  window.closeFalsePositiveModal = closeFalsePositiveModal;
  window.renderFpCandidates = renderFpCandidates;
})();
