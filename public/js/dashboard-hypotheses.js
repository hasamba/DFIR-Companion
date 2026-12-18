// Hypotheses (issue #140) — extracted from dashboard.html (issue #415, tier 3).
//
// pendingHuntHypothesis was the section's one state escape, and it escaped as a WRITE:
// dashboard-data-act.js's clearPendingHunt action assigned `pendingHuntHypothesis = null`
// straight into this binding. Ownership follows use — the owner exports the operation, and the
// caller asks for it. clearPendingHuntHypothesis() is that operation.
(function () {
  "use strict";

  // Status-tracked investigative hypotheses. Auto-generated on synthesis (source "synthesis") +
  // analyst-authored. A PATCH freezes a synthesis hypothesis from auto-refresh (server-side). The
  // panel groups by status and survives synthesis (never wiped).
  let hypotheses = [];
  // #2840: the case the held list was loaded for, the last list load that failed
  // ({ caseId, text }, cleared by the next good load) and a counter naming the newest request.
  let hypothesesCase = null;
  let hypLoadError = null;
  let hypLoadSeq = 0;
  // #2843: the case the Falsification review box was drawn for (null: the box is empty).
  let hypReviewsCase = null;
  let hypMsgCase = null; // #2848: the case the Add and Generate / Review lines were written in
  // #2933: an answer paints only in its own generation (moved by clearHypMessages, never a same-case reload).
  let hypGen = 0;
  const hypLive = (caseId, gen = hypGen) => () => gen === hypGen && caseId === hypCaseOnScreen();
  const onHypReset = (c) => (c === null || c !== hypMsgCase) && clearHypothesesPanel(c); // #2940: another case too
  const HYP_STATUS = [
    ["open", "Open"],
    ["supported", "Supported"],
    ["refuted", "Refuted"],
    ["unknown", "Unknown"],
  ];
  const HYP_STATUS_LABEL = Object.fromEntries(HYP_STATUS);

  // #2843: the case every button here writes to. A card or a review drawn for another case would
  // send its hypothesis id to this one, so nothing is loaded or drawn for a case that is not it.
  function hypCaseOnScreen() {
    const el = document.getElementById("caseId");
    return el ? String(el.value || "").trim() : "";
  }

  function loadHypotheses(caseId) {
    // #2843: a reload asked for by an action of a case the analyst has left (a slow edit, Generate)
    // is dropped — first, so it cannot drop the open case's own lines below.
    if (String(caseId || "").trim() !== hypCaseOnScreen()) return;
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onHypReset);
    // #2848: on any case change, a list held or not (after a cancel, none is).
    if (hypMsgCase !== caseId) clearHypMessages(caseId);
    // The review box is tracked on its own: a Review can answer before its case's list does.
    if (hypReviewsCase !== null && hypReviewsCase !== caseId) {
      hypReviewsCase = null;
      renderHypothesisReviews([]);
    }
    // #2837: a refusal line belongs to the case it was refused in. Synthesis hypotheses can carry
    // the same id in two cases, so it is dropped when another case's list is loaded.
    if (hypWriteError && hypWriteError.caseId !== caseId) hypWriteError = null;
    if (hypLoadError && hypLoadError.caseId !== caseId) hypLoadError = null;
    // #2847: a "test via hunt" link armed in another case is dropped (the switch wiped its note).
    if (pendingHuntHypothesis && pendingHuntHypothesis.caseId !== caseId) clearPendingHuntHypothesis();
    // #2843: the held list is another case's — empty the list now, not when this request
    // answers. Its cards would write to the case just opened.
    if (hypothesesCase !== null && hypothesesCase !== caseId) {
      hypotheses = [];
      hypothesesCase = null;
      renderHypotheses();
    }
    // #2840: only the newest request's outcome is applied. A list request can be held for seconds
    // by the busy-retry wrapper while live pushes start newer ones, so an old failure could land
    // on a newer good list, and an old case's list under a new case.
    const seq = ++hypLoadSeq;
    fetch(`/cases/${caseId}/hypotheses`)
      .then(async (r) => {
        if (!r.ok) throw hypRefusal(r.status, await r.json().catch(() => ({})));
        const list = await r.json();
        // An answer that is not a list is a failed load. It was read as an empty list, which
        // drew "No hypotheses yet" on a case that has hypotheses.
        if (!Array.isArray(list)) throw new Error("the server's answer was not a list");
        return list;
      })
      // Two handlers, not then/catch: a fault while drawing a list that DID load must never be
      // reported as "could not be loaded".
      .then(
        (list) => {
          if (seq !== hypLoadSeq) return;
          hypotheses = list;
          hypothesesCase = caseId;
          hypLoadError = null;
          renderHypotheses();
        },
        (e) => {
          if (seq !== hypLoadSeq) return;
          // The last good list stays on screen only when it is THIS case's. After a case switch
          // the line is shown alone — never the previous case's cards.
          if (hypothesesCase !== caseId) {
            hypotheses = [];
            hypothesesCase = caseId;
          }
          hypLoadError = { caseId, text: hypRefusalText("", e) };
          renderHypotheses();
        },
      );
    // #1111: the coverage-attestation mini-panel lives inside this same section, so it refreshes
    // on every existing loadHypotheses() call site rather than needing its own callers threaded in.
    if (typeof loadEvidenceAttestations === "function") loadEvidenceAttestations(caseId);
  }

  // #2848: a cancelled case load leaves no case open, so nothing drawn for the last one stays.
  function clearHypothesesPanel(caseId = null) {
    hypotheses = [];
    hypothesesCase = hypLoadError = hypWriteError = hypReviewsCase = null;
    hypLoadSeq++; // a list answer still on its way for the cancelled case is not drawn
    renderHypothesisReviews([]);
    clearPendingHuntHypothesis();
    clearHypMessages(caseId); // #2940: at a switch the opening case owns the lines (a reopen of it keeps them)
    renderHypotheses();
  }
  function clearHypMessages(caseId) {
    hypMsgCase = caseId;
    hypGen++; // the older Generate / Review answer no longer frees its button, so free it here
    for (const b of ["hypGenerateBtn", "hypReviewBtn"].map((id) => document.getElementById(id))) if (b) b.disabled = false;
    for (const m of ["hypMsg", "hypGenMsg"].map((id) => document.getElementById(id))) if (m) m.textContent = "";
  }

  function renderHypotheses() {
    const el = document.getElementById("hypList");
    if (!el) return;
    const badge = document.getElementById("hypBadge");
    if (badge) {
      const counts = HYP_STATUS.map(([v, l]) => {
        const n = hypotheses.filter((h) => h.status === v).length;
        return n ? `${n} ${v}` : null;
      }).filter(Boolean);
      badge.textContent = hypotheses.length ? " — " + counts.join(" · ") : "";
    }
    // #2840: a list that could not be loaded says so, as the first line. The reason can be the
    // server's sentence, which carries the case's own text — escaped here. "No hypotheses yet" is a
    // statement about the case, so it is drawn only for a real empty-list answer.
    const loadLine = hypLoadError
      ? `<div class="manual-msg" role="status">The hypotheses could not be loaded (${esc(hypLoadError.text)}). ${hypotheses.length ? "The list below is the last one that loaded." : "Nothing here says the case has no hypotheses."}</div>`
      : "";
    if (!hypotheses.length && loadLine) {
      el.innerHTML = loadLine;
      return;
    }
    // #2843: no list is held (a case switch whose answer is still on its way) — an empty area.
    if (hypothesesCase === null) {
      el.innerHTML = "";
      return;
    }
    if (!hypotheses.length) {
      el.innerHTML =
        "<div data-safe-style='color:var(--text-muted);font-size:12px'>No hypotheses yet — they're auto-generated whenever synthesis runs (after each import). Click <strong>✨ Generate</strong> in the section title to run synthesis now, or add one below.</div>";
      return;
    }
    // ACH ranking (investigation-guidance #14, diagnosticity from #933 item 22): within each status
    // group, order by FEWEST active contradictions first, then most DISTINGUISHING support (the
    // observations that separate this explanation from a named alternative), then support not yet
    // assessed against the alternatives — support that fits every alternative ranks nothing. The
    // keys come from the server's assessment so this list and the report agree; the raw counts are
    // the fallback for a server that predates the assessment.
    const key = (h) => {
      const a = h.assessment;
      return a
        ? [
            a.activeContradictions,
            -(a.support.distinguishing || []).length,
            -(a.support.notAssessedElsewhere || []).length,
          ]
        : [
            (h.contradictingEventIds || []).length,
            -(h.relatedEventIds || []).length,
            0,
          ];
    };
    const achSort = (a, b) => {
      const ka = key(a);
      const kb = key(b);
      return (
        (a.exhausted ? 1 : 0) - (b.exhausted ? 1 : 0) ||
        ka[0] - kb[0] ||
        ka[1] - kb[1] ||
        ka[2] - kb[2] ||
        String(a.title).localeCompare(String(b.title))
      );
    };
    let html = loadLine;
    for (const [v, label] of HYP_STATUS) {
      const group = hypotheses.filter((h) => h.status === v).sort(achSort);
      if (!group.length) continue;
      html += `<div class="hyp-grouphdr">${esc(label)} (${group.length})<span class="hyp-ach-note" title="Analysis of Competing Hypotheses: ranked by fewest active contradictions, then by the support that separates this explanation from a named alternative — never by how much support fits every explanation"> · ranked by fewest contradictions, then distinguishing support</span></div>`;
      html += group.map(renderHypCard).join("");
    }
    el.innerHTML = html;
  }

  function renderHypCard(h) {
    const opts = HYP_STATUS.map(
      ([v, l]) =>
        `<option value="${v}" ${h.status === v ? "selected" : ""}>${l}</option>`,
    ).join("");
    const src =
      h.source === "synthesis"
        ? `<span class="hyp-src synthesis" title="Auto-generated on synthesis">auto</span>`
        : `<span class="hyp-src" title="Analyst-authored">analyst</span>`;
    const outcome = h.expectedOutcome
      ? `<div class="hyp-outcome"><b>Expected:</b> ${esc(h.expectedOutcome)}</div>`
      : "";
    const desc = h.description
      ? `<div class="hyp-desc">${esc(h.description)}</div>`
      : "";
    const chips = [];
    (h.relatedTechniques || []).forEach((t) =>
      chips.push(`<span class="hyp-chip">${esc(t)}</span>`),
    );
    // Counts come from the assessment (#933 item 22): a linked observation that is excluded, marked
    // false positive, missing from the timeline or assessed both ways is linked but NOT counted, and
    // the chip must not read as if it were. Raw link counts are the fallback for an older server.
    const a = h.assessment;
    const linked = (h.relatedEventIds || []).length;
    const counted = a
      ? (a.support.distinguishing || []).length +
        (a.support.consistentWithAlternatives || []).length +
        (a.support.notAssessedElsewhere || []).length
      : linked;
    if (linked)
      chips.push(
        `<span class="hyp-chip" title="supporting observations counted in the assessment / linked to this hypothesis (excluded, false-positive, missing or both-ways links are linked but not counted)">↳ ${counted} of ${linked} linked event${linked === 1 ? "" : "s"} counted</span>`,
      );
    // ACH (#14): active contradictions are the primary ranking signal — show them prominently (red).
    const contraN = a ? a.activeContradictions : (h.contradictingEventIds || []).length;
    if (contraN)
      chips.push(
        `<span class="hyp-chip hyp-contra" title="observations INCONSISTENT with this explanation, counted (ACH: judged by fewest contradictions)">⊖ ${contraN} contradicting</span>`,
      );
    if ((h.relatedIocIds || []).length)
      chips.push(
        `<span class="hyp-chip" title="implicated IOCs">${h.relatedIocIds.length} IOC${h.relatedIocIds.length === 1 ? "" : "s"}</span>`,
      );
    const meta = chips.length
      ? `<div class="hyp-meta">${chips.join("")}</div>`
      : "";
    // ACH (#14): the discriminator — the single artifact that best separates this hypothesis from the
    // leading alternative. Doubles as a concrete collection directive.
    const discrim = h.discriminator
      ? `<div class="hyp-discriminator" title="The artifact that would best separate this hypothesis from the leading alternative — collect it next"><b>🔬 Discriminator:</b> ${esc(h.discriminator)}</div>`
      : "";
    const id = escAttr(h.id);
    // Review flag (#12 FP cascade; #933 item 22 material changes). The server says WHY; a status
    // change or the explicit ✓ clears it — a note or an assignee edit does not.
    const review = h.needsReview
      ? `<span class="hyp-needs-review" title="${escAttr(h.reviewReason || "An event or IOC that supported this hypothesis was marked false positive — re-judge it.")}">⚠️ review required${h.reviewReason ? ": " + esc(h.reviewReason) : ""}</span> <button class="hyp-ack" data-act="hypAcknowledgeReview" data-id="${id}" title="I have reviewed this — clear the flag">✓ reviewed</button>`
      : "";
    // The qualifier (#933 item 22) sits beside the title, never only inside the collapsed block:
    // "no alternative offered" / "no observation separates it from an alternative".
    const qualifierText = String(h.qualifier || "").replace(/ — review required.*$/, "");
    const qualifier =
      qualifierText && !/^review required/.test(qualifierText)
        ? `<span class="hyp-qualifier" title="The status word is the analyst's; this says what the conclusion rests on">— ${esc(qualifierText)}</span>`
        : "";
    // ACH exhaustion (#14): hunts for this hypothesis came back empty → treated as negative knowledge.
    const exhausted = h.exhausted
      ? `<span class="hyp-exhausted" title="${escAttr(h.exhaustedReason || "Hunts for this hypothesis came back empty — treated as settled negative knowledge.")}">⊘ exhausted</span>`
      : "";
    // Dated status-change audit trail (#95) — skipped when there's only the initial entry (nothing
    // has changed since the hypothesis was created).
    const statusHistory = h.statusHistory || [];
    const history =
      statusHistory.length > 1
        ? `<div class="hyp-history" title="Dated status-change history">🕘 ${statusHistory.map((s) => `${esc(HYP_STATUS_LABEL[s.status] || s.status)} (${esc(String(s.changedAt || "").slice(0, 10))})`).join(" → ")}</div>`
        : "";
    // #2837: why the server refused the last write to this card. The sentence can hold the case's
    // own name, so it is escaped like every other string drawn here.
    const refused =
      hypWriteError && hypWriteError.id === h.id && hypWriteError.caseId === hypothesesCase
        ? `<div class="manual-msg" role="status">${esc(hypWriteError.text)}</div>`
        : "";
    return (
      `<div class="hyp ${escAttr(h.status)}${h.needsReview ? " needs-review" : ""}${h.exhausted ? " exhausted" : ""}" data-id="${id}">` +
      `<div class="hyp-row1">` +
      `<select class="hyp-status" aria-label="Hypothesis status" data-act="hypPatchStatus" data-act-on="change" data-id="${id}">${opts}</select>` +
      `<span class="hyp-title">${esc(h.title)}</span>${qualifier}${src}${review}${exhausted}` +
      // #14 deferred: link the NEXT deployed hunt to this hypothesis, so an empty result exhausts it.
      (h.status === "open" && !h.exhausted
        ? ` <button class="hyp-hunt" data-act="linkNextHunt" data-id="${id}" data-t="${escAttr(h.title)}" title="Deploy a Velociraptor hunt to test this hypothesis — the next hunt you launch is linked, so an empty result counts as a miss against it (→ exhausted). A hunt deployed as a live snapshot is not linked: its empty result is not a miss.">🎯 test via hunt</button>`
        : "") +
      `<button class="hyp-del" data-act="hypDelete" data-id="${id}" title="Delete">✕</button>` +
      `</div>${outcome}${desc}${discrim}${meta}${renderEvidenceAssessment(h)}${history}` +
      `<div class="hyp-row2">` +
      `<input class="hyp-assignee" placeholder="assignee" value="${escAttr(h.assignee || "")}" data-act="hypPatchAssignee" data-act-on="change" data-id="${id}" />` +
      `<input class="hyp-notes" placeholder="notes" value="${escAttr(h.notes || "")}" data-act="hypPatchNotes" data-act-on="change" data-id="${id}" />` +
      `</div>${refused}` +
      `</div>`
    );
  }

  // Evidence assessment (#933 item 22): what this conclusion rests on, read across the set of
  // alternatives. Every row is one observation with its bearing; an analyst can exclude one from
  // THIS assessment with a reason (an audit trail — the event and the link stay) or restore it.
  // Counts are counts of observations, never a probability.
  const BEARING = {
    distinguishing: ["separates this from", "hyp-ev-distinguishing"],
    consistent: ["consistent with the alternatives that assessed it", "hyp-ev-shared"],
    unassessed: ["not assessed against the alternatives", "hyp-ev-unassessed"],
    contraDistinguishing: ["contradiction — supports", "hyp-ev-contra"],
    contraAll: ["contradiction — against every explanation that assessed it", "hyp-ev-contra"],
    contraUnassessed: ["contradiction — not assessed against the alternatives", "hyp-ev-contra"],
    both: ["assessed both ways — counted for nothing", "hyp-ev-unassessed"],
  };
  function renderEvidenceAssessment(h) {
    const a = h.assessment;
    if (!a) return "";
    const id = escAttr(h.id);
    const rows = new Map((h.evidence || []).map((r) => [r.eventId, r]));
    const names = (refs) => (refs || []).map((r) => `'${esc(r.title)}'`).join(", ");
    const row = (eventId, bearingKey, tail, excluded) => {
      const r = rows.get(eventId) || { present: false, uncertainty: [] };
      const [label, cls] = BEARING[bearingKey];
      const when = r.present ? `${esc(String(r.timestamp || "").slice(0, 19))} — ${esc(r.description || "")}` : `<code>${esc(eventId)}</code> — observation no longer in the timeline`;
      const notes = (r.uncertainty || []).length ? ` <span class="hyp-ev-note" title="Read from the record itself">[${esc(r.uncertainty.join("; "))}]</span>` : "";
      const act = excluded
        ? `<button class="hyp-ev-act" data-act="hypRestoreEvidence" data-id="${id}" data-ev="${escAttr(eventId)}" title="Put this observation back into the assessment (the exclusion stays in the audit trail)">restore</button>`
        : `<button class="hyp-ev-act" data-act="hypExcludeStart" data-id="${id}" data-ev="${escAttr(eventId)}" title="Exclude this observation from THIS hypothesis's assessment, with a reason. The event and the link are kept.">exclude</button>`;
      return `<li class="hyp-ev ${cls}${excluded ? " hyp-ev-excluded" : ""}"><span class="hyp-ev-bearing">${esc(label)}${tail ? " " + tail : ""}</span> ${when}${notes} ${act}<span class="hyp-ev-form" data-ev="${escAttr(eventId)}"></span></li>`;
    };
    const items = [];
    (a.support.distinguishing || []).forEach((d) => items.push(row(d.eventId, "distinguishing", names(d.separatesFrom))));
    (a.support.consistentWithAlternatives || []).forEach((d) => items.push(row(d.eventId, "consistent", `(${d.assessedBy} assessed it, ${d.notAssessedBy} did not)`)));
    (a.support.notAssessedElsewhere || []).forEach((e) => items.push(row(e, "unassessed", "")));
    (a.contradiction.distinguishing || []).forEach((d) => items.push(row(d.eventId, "contraDistinguishing", names(d.supports))));
    (a.contradiction.againstEveryAssessed || []).forEach((d) => items.push(row(d.eventId, "contraAll", `(${d.assessedBy} assessed it, ${d.notAssessedBy} did not)`)));
    (a.contradiction.notAssessedElsewhere || []).forEach((e) => items.push(row(e, "contraUnassessed", "")));
    (a.assessedBothWays || []).forEach((e) => items.push(row(e, "both", "")));
    const excludedRows = (h.excludedEvidence || []).map((x) => {
      const r = rows.get(x.eventId) || { present: false, uncertainty: [] };
      const what = r.present ? `${esc(String(r.timestamp || "").slice(0, 19))} — ${esc(r.description || "")}` : `<code>${esc(x.eventId)}</code>`;
      const closed = x.restoredAt ? ` <span class="hyp-ev-note">(restored ${esc(String(x.restoredAt).slice(0, 10))}${x.restoredBy === "unlinked" ? ", unlinked" : ""})</span>` : "";
      const act = x.restoredAt ? "" : ` <button class="hyp-ev-act" data-act="hypRestoreEvidence" data-id="${id}" data-ev="${escAttr(x.eventId)}" title="Put this observation back into the assessment (the exclusion stays in the audit trail)">restore</button>`;
      return `<li class="hyp-ev hyp-ev-excluded"><span class="hyp-ev-bearing">excluded by ${esc(x.by || "analyst")} on ${esc(String(x.excludedAt).slice(0, 10))}</span> ${what} — ${esc(x.reason || "")}${closed}${act}</li>`;
    });
    const notCounted = (a.notCounted || []).map((n) => `<li class="hyp-ev hyp-ev-unassessed"><span class="hyp-ev-bearing">not counted (${esc(n.reason)})</span> <code>${esc(n.eventId)}</code></li>`);
    const alternatives = a.alternatives.length
      ? `Alternatives considered${a.alternativesSource === "analyst" ? " (named by you)" : ""}: ${a.alternatives.map((x) => `'${esc(x.title)}' (${esc(HYP_STATUS_LABEL[x.status] || x.status)})`).join(", ")}`
      : "No alternative was offered, so no observation can separate this from one.";
    const others = hypotheses.filter((o) => o.id !== h.id);
    const altPicker = others.length
      ? `<details class="hyp-alts"><summary title="Narrow the competing set when a title is not a real alternative (a different kill-chain phase, a duplicate). Empty = every live hypothesis.">name the alternatives</summary>${others
          .map(
            (o) =>
              `<label class="hyp-alt"><input type="checkbox" data-act="hypToggleAlternative" data-act-on="change" data-id="${id}" data-alt="${escAttr(o.id)}" ${(h.alternativeIds || []).includes(o.id) ? "checked" : ""}/> ${esc(o.title)} <span class="hyp-ev-note">(${esc(HYP_STATUS_LABEL[o.status] || o.status)})</span></label>`,
          )
          .join("")}</details>`
      : "";
    return (
      `<details class="hyp-assessment"><summary>evidence assessment <span class="hyp-ev-note">${esc(a.reading)}</span></summary>` +
      `<div class="hyp-alternatives">${alternatives}</div>${altPicker}` +
      (items.length || excludedRows.length || notCounted.length
        ? `<ul class="hyp-ev-list">${items.join("")}${excludedRows.join("")}${notCounted.join("")}</ul>`
        : `<div class="hyp-ev-note">No linked observation counted.</div>`) +
      `</details>`
    );
  }

  // The inline reason form for an exclusion — no browser dialogs (they block the extension).
  function hypExcludeStart(id, eventId) {
    const card = document.querySelector(`.hyp[data-id="${CSS.escape(id)}"]`);
    const slot = card && card.querySelector(`.hyp-ev-form[data-ev="${CSS.escape(eventId)}"]`);
    if (!slot) return;
    slot.innerHTML =
      `<input class="hyp-ev-reason" placeholder="why it does not bear on this question (required)" /> ` +
      `<button class="hyp-ev-act" data-act="hypExcludeConfirm" data-id="${escAttr(id)}" data-ev="${escAttr(eventId)}">confirm</button> ` +
      `<button class="hyp-ev-act" data-act="hypExcludeCancel" data-id="${escAttr(id)}" data-ev="${escAttr(eventId)}">cancel</button>`;
    const input = slot.querySelector("input");
    if (input) input.focus();
  }
  function hypExcludeCancel(id, eventId) {
    const card = document.querySelector(`.hyp[data-id="${CSS.escape(id)}"]`);
    const slot = card && card.querySelector(`.hyp-ev-form[data-ev="${CSS.escape(eventId)}"]`);
    if (slot) slot.innerHTML = "";
  }
  function hypExcludeConfirm(id, eventId) {
    const caseId = document.getElementById("caseId").value.trim();
    const card = document.querySelector(`.hyp[data-id="${CSS.escape(id)}"]`);
    const input = card && card.querySelector(`.hyp-ev-form[data-ev="${CSS.escape(eventId)}"] input`);
    const reason = input ? input.value.trim() : "";
    if (!caseId || !reason) {
      if (input) input.placeholder = "a reason is required — it is the audit trail";
      return;
    }
    hypWrite(caseId, id, "not excluded: ", `/cases/${caseId}/hypotheses/${encodeURIComponent(id)}/exclusions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ eventId, reason }),
    });
  }
  function hypRestoreEvidence(id, eventId) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    hypWrite(caseId, id, "not restored: ", `/cases/${caseId}/hypotheses/${encodeURIComponent(id)}/exclusions/${encodeURIComponent(eventId)}`, {
      method: "DELETE",
    });
  }
  function hypAcknowledgeReview(id) {
    hypPatch(id, { acknowledgeReview: true });
  }
  function hypToggleAlternative(id, altId, checked) {
    const h = hypotheses.find((x) => x.id === id);
    if (!h) return;
    const cur = new Set(h.alternativeIds || []);
    if (checked) cur.add(altId);
    else cur.delete(altId);
    hypPatch(id, { alternativeIds: [...cur] });
  }

  // #2837: the last write the server refused, as { caseId, id, text } — drawn as one line inside that
  // hypothesis's card. Kept as state so it survives the list reload and any live redraw; the next
  // accepted write clears it.
  let hypWriteError = null;

  // Every write a card makes (edit, delete, exclude, restore) goes through here. These used to
  // ignore the answer, so a refusal — a closed case is the common one — put the control back on
  // the saved value with no word of why, and a lost connection left the unsaved value on screen.
  function hypWrite(caseId, id, prefix, url, init) {
    const live = hypLive(caseId);
    fetch(url, init)
      .then(async (r) => {
        // A success body is never read: a delete answers 204 with none.
        if (!r.ok) throw hypRefusal(r.status, await r.json().catch(() => ({})));
      })
      // Two handlers, not then/catch: a fault while redrawing an ACCEPTED write must never be
      // reported as "not saved".
      .then(
        () => {
          if (!live()) return; // #2933: the analyst switched case, or cancelled and reopened it
          hypWriteError = null;
          loadHypotheses(caseId);
        },
        (e) => {
          if (!live()) return;
          hypWriteError = { caseId, id, text: hypRefusalText(prefix, e) };
          // Redraw first: it puts the control back on the saved value and shows the reason even
          // when the reload below fails too (no connection). The reload is what shows the truth.
          renderHypotheses();
          loadHypotheses(caseId);
        },
      );
  }

  function hypPatch(id, patch) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    hypWrite(caseId, id, "not saved: ", `/cases/${caseId}/hypotheses/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(patch),
    });
  }

  // #14 deferred: arm the NEXT deployed Velociraptor hunt to test a specific hypothesis. Consumed once
  // by launchHuntInto (which stamps relatedHypothesisId on the deploy). A visible note + one-click cancel
  // so the analyst knows the link is pending.
  let pendingHuntHypothesis = null;
  function linkNextHuntToHypothesis(id, title) {
    // #2847: the case it was armed in — a hunt in another case never carries this id.
    pendingHuntHypothesis = { id, title: title || id, caseId: hypCaseOnScreen() };
    const msg = document.getElementById("suggestHuntsMsg");
    if (msg)
      msg.innerHTML = `🎯 next hunt will test hypothesis “${esc(pendingHuntHypothesis.title)}” — <a href="#" data-act="clearPendingHunt" data-safe-style="color:var(--accent)">cancel</a>`;
    const sec = document.getElementById("sec-velohunts");
    if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  // Clear the pending link WITHOUT consuming it into a hunt — the analyst's explicit cancel.
  // dashboard-data-act.js used to assign `pendingHuntHypothesis = null` from its own scope, which
  // only worked because classic scripts share one global lexical environment. It asks now.
  function clearPendingHuntHypothesis() {
    pendingHuntHypothesis = null;
  }

  // Read + clear the pending hypothesis link (used by launchHuntInto). #2847: handed out only to a
  // hunt in the case it was armed in; always cleared, whichever case asks.
  function consumePendingHuntHypothesis(caseId) {
    const p = pendingHuntHypothesis;
    pendingHuntHypothesis = null;
    const msg = document.getElementById("suggestHuntsMsg");
    if (msg && p) msg.textContent = "";
    return p && p.caseId && p.caseId === String(caseId || "").trim() ? p.id : undefined;
  }

  function hypDelete(id) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    hypWrite(caseId, id, "not deleted: ", `/cases/${caseId}/hypotheses/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  // On-demand falsification review (#71): weigh each OPEN hypothesis's supporting vs. refuting evidence
  // and recommend a status. ADVISORY — the review NEVER changes a hypothesis; the analyst clicks "Apply"
  // (a normal PATCH, which marks it analystTouched) to accept a recommendation. Ephemeral: results live
  // only in the panel until the next review. stopPropagation so the h2 click doesn't collapse the section.
  const HYP_REVIEW_STATUS_LABEL = {
    supported: "Supported",
    refuted: "Refuted",
    unknown: "Unknown",
    open: "Keep open",
  };
  function renderHypothesisReviews(reviews) {
    const el = document.getElementById("hypReviewResults");
    if (!el) return;
    if (!reviews || !reviews.length) {
      el.innerHTML = "";
      return;
    }
    const bullets = (arr, kind) =>
      arr && arr.length
        ? `<ul class="hyp-rev-list ${kind}">` +
          arr.map((b) => `<li>${esc(b)}</li>`).join("") +
          "</ul>"
        : `<div class="hyp-rev-none">none found</div>`;
    el.innerHTML =
      `<div class="hyp-rev-box"><div class="hyp-rev-hdr">🔎 Falsification review <span class="hyp-rev-sub">evidence for vs. against each open hypothesis — recommendations are advisory; click <em>Apply</em> to accept one</span></div>` +
      reviews
        .map((r) => {
          const st = r.recommendedStatus || "unknown";
          const apply =
            st === "open"
              ? ""
              : `<button class="hyp-rev-apply" data-act="hypApplyReview" data-id="${escAttr(r.hypothesisId)}" data-st="${escAttr(st)}" title="Set this hypothesis's status to ${esc(HYP_REVIEW_STATUS_LABEL[st] || st)} (marks it analyst-edited)">Apply → ${esc(HYP_REVIEW_STATUS_LABEL[st] || st)}</button>`;
          return (
            `<div class="hyp-rev-item">` +
            `<div class="hyp-rev-title">${esc(r.title)}<span class="hyp-rev-rec ${esc(st)}">recommends: ${esc(HYP_REVIEW_STATUS_LABEL[st] || st)}</span>${apply}</div>` +
            `<div class="hyp-rev-cols"><div class="hyp-rev-for"><b>Supports</b>${bullets(r.supportingEvidence, "for")}</div>` +
            `<div class="hyp-rev-against"><b>Refutes / weakens</b>${bullets(r.refutingEvidence, "against")}</div></div>` +
            (r.rationale
              ? `<div class="hyp-rev-rat">${esc(r.rationale)}</div>`
              : "") +
            `</div>`
          );
        })
        .join("") +
      `</div>`;
  }

  function hypApplyReview(id, status) {
    hypPatch(id, { status });
    // Clear the applied recommendation's Apply affordance by re-rendering after the patch reloads.
  }

  // Promote a notebook hypothesis entry into a tracked hypothesis (the notebook→hypothesis bridge).
  function promoteToHypothesis(id) {
    const caseId = document.getElementById("caseId").value.trim();
    // Asked of the notebook rather than reached for: notebookEntries is its state, not ours.
    const entry =
      typeof notebookEntry === "function" ? notebookEntry(id) : null;
    const msg = document.getElementById("nbMsg");
    if (!caseId || !entry) return;
    if (msg) msg.textContent = "promoting…";
    const live = hypLive(caseId);
    fetch(`/cases/${caseId}/hypotheses`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        title: entry.text.slice(0, 200),
        description: entry.text.length > 200 ? entry.text : "",
        author: investigatorName(),
      }),
    })
      .then(async (r) => {
        if (!r.ok) {
          const body = await r.json().catch(() => ({}));
          // A Presidio hold waits for the analyst — it is not a failure (#1782).
          if (typeof presidioHold === "function" && presidioHold(r.status, body))
            throw Object.assign(new Error("presidio hold"), { presidioHold: true });
          throw hypRefusal(r.status, body);
        }
        return r.json();
      })
      .then(() => {
        if (!live()) return; // #2933
        if (msg) msg.textContent = "promoted ✓ — see the Hypotheses panel";
        loadHypotheses(caseId);
        const sec = document.getElementById("sec-hypotheses");
        if (sec) {
          sec.classList.remove("collapsed");
          sec.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      })
      // Never swallow silently — a 404 here means a stale server (the #1 gotcha), and the analyst
      // must see why nothing happened instead of a dead button.
      .catch((e) => {
        if (!live()) return; // #2848/#2933: a late answer for a case left behind, or before a cancel
        if (msg && e.presidioHold) {
          msg.textContent = presidioHoldText("Promote");
          return;
        }
        if (msg) msg.textContent = hypRefusalText("promote failed: ", e);
      });
  }

  // #2832: a refused promote/add used to print only "HTTP 423 — restart the companion server",
  // dropping the reason the server gave (a closed case, a case file that needs repair) and sending
  // the analyst to restart a healthy server. The server's sentence is carried on the error when
  // there is one; the bare status is kept for an answer with no sentence.
  function hypRefusal(status, body) {
    const said = body && typeof body.error === "string" ? body.error.trim() : "";
    return said
      ? Object.assign(new Error(said), { serverSaid: true })
      : new Error("HTTP " + status);
  }

  // The restart advice is for a stale server's 404, which carries no sentence — so it is printed
  // only then. The sentence can hold the case's own text: callers set it with textContent, or
  // escape it where the line is drawn as markup (the card's refusal line, #2837).
  function hypRefusalText(prefix, e) {
    return e && e.serverSaid
      ? prefix + e.message
      : prefix + ((e && e.message) || "unknown error") + " — restart the companion server if this 404s";
  }

  // Three buttons wired at load. In a <head> script these run before the markup exists, so they
  // are initializer work, not module body.
  function initHypotheses() {
    document.getElementById("hypAddBtn").onclick = function () {
      const caseId = document.getElementById("caseId").value.trim();
      const title = document.getElementById("hypTitle").value.trim();
      const expectedOutcome = document
        .getElementById("hypOutcome")
        .value.trim();
      const status = document.getElementById("hypStatus").value;
      const msg = document.getElementById("hypMsg");
      if (!caseId || !title) {
        msg.textContent = "title required";
        return;
      }
      msg.textContent = "adding…";
      const live = hypLive(caseId);
      fetch(`/cases/${caseId}/hypotheses`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          title,
          expectedOutcome,
          status,
          author: investigatorName(),
        }),
      })
        .then(async (r) => {
          if (!r.ok) {
            const body = await r.json().catch(() => ({}));
            // A Presidio hold waits for the analyst — it is not a failure (#1782).
            if (typeof presidioHold === "function" && presidioHold(r.status, body))
              throw Object.assign(new Error("presidio hold"), { presidioHold: true });
            throw hypRefusal(r.status, body);
          }
          return r.json();
        })
        .then(() => {
          if (!live()) return; // #2933: the reopened case's inputs are not cleared by an older add
          document.getElementById("hypTitle").value = "";
          document.getElementById("hypOutcome").value = "";
          msg.textContent = "";
          loadHypotheses(caseId);
        })
        .catch((e) => {
          if (!live()) return;
          if (e.presidioHold) {
            msg.textContent = presidioHoldText("Add hypothesis");
            return;
          }
          msg.textContent = hypRefusalText("failed: ", e);
        });
    };
    // On-demand hypothesis generation (#140): hypotheses are a byproduct of synthesis, so this just
    // runs a forced synthesis (same endpoint/force as the toolbar Synthesize button) and reloads the
    // panel. Analyst-touched/authored hypotheses are frozen server-side; only pristine auto ones refresh.
    // stopPropagation so the h2 click doesn't toggle the section collapse (same guard as genExec/genNarrative).
    document
      .getElementById("hypGenerateBtn")
      .addEventListener("click", function (e) {
        e.stopPropagation();
        const caseId = document.getElementById("caseId").value.trim();
        const msg = document.getElementById("hypGenMsg");
        const btn = document.getElementById("hypGenerateBtn");
        if (!caseId) {
          msg.textContent = "open a case first";
          return;
        }
        btn.disabled = true;
        msg.textContent = "synthesizing…";
        const live = hypLive(caseId);
        fetch(`/cases/${caseId}/synthesize`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        })
          .then((r) => {
            if (r.status === 423)
              return r.json().then((p) => {
                throw Object.assign(new Error(p.error || "Case is closed"), {
                  locked: true,
                });
              });
            // A Presidio hold is a question for the analyst, not a failure (#1782).
            if (r.status === 409)
              return r.json().then((body) => {
                if (typeof presidioHold === "function" && presidioHold(r.status, body))
                  throw Object.assign(new Error(presidioHoldText("Hypothesis generation")), {
                    presidioHold: true,
                  });
                // #2828: so is the duplicate-host gate — say what to do, never the raw code.
                if (typeof hostMergeHold === "function" && hostMergeHold(r.status, body))
                  throw Object.assign(new Error(hostMergeHoldText("Hypothesis generation", body)), {
                    hostMergeHold: true,
                  });
                throw hypRefusal(r.status, body); // #3813: the server's sentence, no restart advice
              });
            if (!r.ok) throw new Error("HTTP " + r.status);
            return r.json();
          })
          .then((p) => {
            if (!live()) return; // #2933
            if (p.error) return void (msg.textContent = "failed: " + p.error);
            msg.textContent = "";
            loadHypotheses(caseId);
            // refresh the rest of the case in case the WS push was missed
            fetch(`/cases/${caseId}/state`)
              .then((r) => r.json())
              .then((st) => live() && render(st)) // #2933: the follow-up read too
              .catch(() => {});
            loadSynthMeta(caseId);
          })
          .catch((e) => {
            if (!live()) return;
            msg.textContent = e.presidioHold || e.hostMergeHold ? e.message : hypRefusalText("failed: ", e);
          })
          .finally(() => live() && (btn.disabled = false));
      });
    document
      .getElementById("hypReviewBtn")
      .addEventListener("click", function (e) {
        e.stopPropagation();
        const caseId = document.getElementById("caseId").value.trim();
        const msg = document.getElementById("hypGenMsg");
        const btn = document.getElementById("hypReviewBtn");
        if (!caseId) {
          msg.textContent = "open a case first";
          return;
        }
        btn.disabled = true;
        msg.textContent = "reviewing hypotheses…";
        const live = hypLive(caseId);
        fetch(`/cases/${caseId}/hypothesis-review`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        })
          .then(async (r) => {
            if (!r.ok) {
              const p = await r.json().catch(() => ({}));
              // A Presidio hold waits for the analyst — it is not a failure (#1782).
              if (typeof presidioHold === "function" && presidioHold(r.status, p))
                throw Object.assign(new Error("presidio hold"), { presidioHold: true });
              throw hypRefusal(r.status, p); // #3813
            }
            return r.json();
          })
          .then((p) => {
            // #2843: an answer for a case the analyst has left is not drawn — its Apply buttons
            // would write to the open case, and "nothing to review" would be said of the wrong one.
            if (!live()) return; // #2933: nor one from before a cancel or an A -> B -> A
            hypReviewsCase = caseId;
            renderHypothesisReviews(p.reviews);
            msg.textContent = p.reviews && p.reviews.length ? "" : "no open hypotheses to review";
          })
          .catch((e) => {
            if (!live()) return;
            msg.textContent = e.presidioHold
              ? presidioHoldText("Hypothesis review")
              : hypRefusalText("failed: ", e);
          })
          .finally(() => live() && (btn.disabled = false));
      });
  }

  window.loadHypotheses = loadHypotheses;
  window.hypPatch = hypPatch;
  window.linkNextHuntToHypothesis = linkNextHuntToHypothesis;
  window.consumePendingHuntHypothesis = consumePendingHuntHypothesis;
  window.clearPendingHuntHypothesis = clearPendingHuntHypothesis;
  window.clearHypothesesPanel = clearHypothesesPanel;
  window.hypDelete = hypDelete;
  window.hypApplyReview = hypApplyReview;
  window.hypExcludeStart = hypExcludeStart;
  window.hypExcludeCancel = hypExcludeCancel;
  window.hypExcludeConfirm = hypExcludeConfirm;
  window.hypRestoreEvidence = hypRestoreEvidence;
  window.hypAcknowledgeReview = hypAcknowledgeReview;
  window.hypToggleAlternative = hypToggleAlternative;
  window.promoteToHypothesis = promoteToHypothesis;
  window.initHypotheses = initHypotheses;
})();
