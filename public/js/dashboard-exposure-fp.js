// Customer exposure, false-positive markers, learned patterns and source trust — extracted
// from dashboard.html (issue #415, tier 3).
//
// Four features that shared a banner with renderIocs, which is why the whole 637-line block read
// as core machinery and sat untouched. Splitting the banner immediately above renderIocs left
// these 276 lines with ZERO escapes.
//
// That is the second block freed this way after the kill chain, and the pattern is now explicit:
// a section flagged core because it CONTAINS a spine function is not 637 lines of spine. The spine
// is 843 lines across six functions; everything else in those sections is ordinary feature code.
(function () {
  "use strict";

  // One result as a table row. Every value comes from a provider or the case, so all of it is escaped.
  function exposureRow(r) {
    // The headline (breach / exposed host) links to the provider's report when one exists
    // — e.g. Shodan's https://www.shodan.io/host/<ip>.
    const name = r.breach ? `<strong>${esc(r.breach)}</strong>` : "";
    const head = name && r.sourceUrl
      ? `<a href="${escAttr(r.sourceUrl)}" target="_blank" rel="noopener" data-safe-style="color:var(--accent);text-decoration:underline">${name} ↗</a>`
      : name;
    // An email lookup names the same address as target and as result: print it once.
    const email = r.email && r.email !== r.target ? `<br>${esc(r.email)}` : "";
    const details = [
      r.secretPresent ? `<span class="sev-High">credential material present</span>` : "",
      r.exposedData && r.exposedData.length ? `<small>${esc(r.exposedData.slice(0, 6).join(", "))}</small>` : "",
    ].filter(Boolean);
    return (
      `<tr><td>${esc(r.provider)}</td><td>${esc(r.targetType)}: ${esc(r.target)}${email}</td><td>${head}</td>` +
      `<td>${esc(r.breachDate || "")}</td><td>${details.join("<br>")}</td></tr>`
    );
  }

  function renderCustomerExposure(j) {
    const el = document.getElementById("customerExposure");
    if (!el) return;
    const targets = j.targets || { domains: [], emails: [] };
    const effective = j.effectiveTargets || targets;
    // Chip state: manual domains/emails (removable) + emails auto-discovered by the investigation
    // (shown as dashed "auto" chips, always included). New/typed items appear as chips and are
    // included by default — remove an unwanted one with its ×.
    ceDomains = (targets.domains || []).slice();
    ceEmails = (targets.emails || []).slice();
    ceAutoDomains = (effective.domains || []).filter(
      (d) => !ceDomains.includes(d),
    );
    ceAutoEmails = (effective.emails || []).filter(
      (e) => !ceEmails.includes(e),
    );
    renderCeChips();
    const exposure = j.exposure || {};
    const results = exposure.results || [];
    const errors = exposure.errors || [];
    const configured = !!j.anyConfigured;
    document.getElementById("runCustomerExposure").disabled = !configured;
    // Provider picker (like the enrichment per-source selection): a checkbox per configured
    // provider, checked when in the saved selection (or all when no selection is stored).
    const allProviders = j.providers || [];
    const sel =
      targets.providers && targets.providers.length ? targets.providers : null; // null = all
    const provBox = document.getElementById("ceProviders");
    if (provBox) {
      provBox.innerHTML = allProviders.length
        ? "Run on: " +
          allProviders
            .map(
              (name) =>
                `<label data-safe-style="margin-right:12px;cursor:pointer"><input type="checkbox" class="ce-prov" value="${escAttr(name)}" ${!sel || sel.includes(name) ? "checked" : ""}> ${esc(name)}</label>`,
            )
            .join("")
        : "<span data-safe-style='color:var(--sev-high)'>No exposure provider is set up. Add an API key in Settings, then restart.</span>" +
          "<button type='button' class='q-tip' aria-label='Which settings to add' data-tip='Set DFIR_LEAKCHECK_KEY, DFIR_HIBP_KEY, DFIR_DEHASHED_KEY, DFIR_SHODAN_KEY or DFIR_CROWDSTRIKE_CLIENT_ID, then restart.'></button>";
    }
    // Show the providers that ACTUALLY ran in the last check (exposure.providers), not every
    // configured provider (j.providers) — otherwise a Shodan-only run still listed LeakCheck.
    const providers = (exposure.providers || []).join(", ") || "none";
    const checked = exposure.checkedAt
      ? `Last checked ${esc(new Date(exposure.checkedAt).toLocaleString())}`
      : "Not checked yet";
    const targetLine = `Domains: ${(effective.domains || []).map(esc).join(", ") || "none"} · Emails: ${(effective.emails || []).map(esc).join(", ") || "none"}`;
    // Show only rows where a provider actually found something — clean "checked, no breach"
    // rows are hidden (mirrors hasExposureFinding in customerExposure.ts; the providers/targets
    // lines above still record what was checked).
    const found = results.filter(
      (r) =>
        (r.breach && String(r.breach).trim()) ||
        (r.exposedData && r.exposedData.length) ||
        r.secretPresent,
    );
    const rows = found.length
      ? `<div class="vql-result-wrap" tabindex="0" role="region" aria-label="Exposure results"><table class="vql-result"><thead><tr>` +
        `<th>Source</th><th>Checked</th><th>Result</th><th>Date</th><th>Details</th></tr></thead><tbody>${found.map(exposureRow).join("")}</tbody></table></div>`
      : "<div data-safe-style='color:var(--text-muted)'>No exposures found.</div>";
    const errs = errors.length
      ? `<details><summary>${errors.length} provider error${errors.length !== 1 ? "s" : ""}</summary>${errors.map((e) => `<div data-safe-style="color:var(--sev-high)">${esc(e.provider)} ${esc(e.targetType)} ${esc(e.target)}: ${esc(e.error)}</div>`).join("")}</details>`
      : "";
    el.innerHTML = `<div data-safe-style="color:var(--text-muted);font-size:12px">${checked} · Providers: ${esc(providers)}<br>${targetLine}</div>${rows}${errs}`;
  }
  // #2933: the panel had no owner at all — any case's answer painted, and a target save after a switch
  // could PUT the previous case's chips onto this one. ceCase owns it, ceSeq names the newest load, ceGen
  // moves only when the owner changes (a cancel too), and ceKnown says this case's targets have loaded.
  let ceCase = null, ceSeq = 0, ceGen = 0, ceKnown = false;
  const ceLive = (caseId, gen = ceGen) => () => gen === ceGen && fpOnScreen(caseId);
  function clearCustomerExposure(caseId) {
    ceGen++;
    ceCase = caseId;
    ceKnown = false;
    ceDomains = [], ceEmails = [], ceAutoDomains = [], ceAutoEmails = [];
    renderCeChips();
    for (const id of ["customerExposure", "ceProviders", "customerExposureMsg"]) {
      const el = document.getElementById(id);
      if (el) el.textContent = "";
    }
  }
  function loadCustomerExposure(caseId) {
    if (!caseId || !fpOnScreen(caseId)) return; // a late caller for a case the analyst has left
    fpListenReset();
    if (ceCase !== caseId) clearCustomerExposure(caseId); // before the hidden-panel skip: A -> B(hidden) -> A
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("customerExposure", caseId)) return; // #2854 hidden: load on reveal
    const seq = ++ceSeq, live = ceLive(caseId);
    fetch(`/cases/${caseId}/customer-exposure`)
      .then((r) => r.json())
      .then((j) => {
        if (seq !== ceSeq || !live()) return;
        ceKnown = true;
        renderCustomerExposure(j);
      })
      .catch(() => {
        if (seq !== ceSeq || !live()) return;
        document.getElementById("customerExposure").innerHTML =
          "<span data-safe-style='color:var(--sev-high)'>Customer exposure endpoints unavailable — restart the companion server.</span>";
      });
  }
  let ceDomains = [],
    ceEmails = [],
    ceAutoDomains = [],
    ceAutoEmails = [];
  function selectedExposureProviders() {
    return Array.from(document.querySelectorAll(".ce-prov:checked")).map(
      (c) => c.value,
    );
  }
  function renderCeChips() {
    const dom = document.getElementById("ceDomainChips");
    const em = document.getElementById("ceEmailChips");
    if (dom)
      dom.innerHTML =
        ceDomains.map((d) => ceChip(d, "domain", false)).join("") +
          ceAutoDomains.map((d) => ceChip(d, "domain", true)).join("") ||
        "<span data-safe-style='color:var(--text-faint);font-size:11px'>no customer domains yet</span>";
    if (em)
      em.innerHTML =
        ceEmails.map((e) => ceChip(e, "email", false)).join("") +
          ceAutoEmails.map((e) => ceChip(e, "email", true)).join("") ||
        "<span data-safe-style='color:var(--text-faint);font-size:11px'>no customer emails yet</span>";
  }
  // Persist the current chip + provider state. Called on every add/remove/toggle so a new item is
  // active immediately (no separate Save step), then reload to refresh auto-discovered emails.
  function ceAutosaveTargets() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    renderCeChips();
    const msg = document.getElementById("customerExposureMsg");
    // #2933: never save before this case's own targets have loaded — the list would be another case's.
    if (ceCase !== caseId || !ceKnown) return void (msg.textContent = "not saved — this case's targets are still loading");
    msg.textContent = "saving…";
    const live = ceLive(caseId);
    fetch(`/cases/${encodeURIComponent(caseId)}/customer-exposure/targets`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        domains: ceDomains,
        emails: ceEmails,
        providers: selectedExposureProviders(),
      }),
    })
      .then(async (r) => {
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
        return j;
      })
      .then(() => {
        if (!live()) return; // #2933: the analyst switched case, or cancelled and reopened it
        msg.textContent = "saved";
        loadCustomerExposure(caseId);
        setTimeout(() => {
          if (live() && msg.textContent === "saved") msg.textContent = "";
        }, 1500);
      })
      .catch((e) => {
        if (live()) msg.textContent = "save failed: " + e.message;
      });
  }
  function ceAddTarget(kind, value) {
    const n = String(value || "")
      .trim()
      .toLowerCase();
    if (!n) return;
    const list = kind === "domain" ? ceDomains : ceEmails;
    if (!list.includes(n)) {
      list.push(n);
      ceAutosaveTargets();
    }
  }
  function ceRemoveTarget(kind, value) {
    if (kind === "domain") ceDomains = ceDomains.filter((d) => d !== value);
    else ceEmails = ceEmails.filter((e) => e !== value);
    ceAutosaveTargets();
  }
  function runCustomerExposureCheck() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    const msg = document.getElementById("customerExposureMsg"), live = ceLive(caseId);
    msg.textContent = "checking…";
    fetch(`/cases/${encodeURIComponent(caseId)}/customer-exposure/check`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ providers: selectedExposureProviders() }),
    })
      .then(async (r) => {
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
        return j;
      })
      .then((j) => {
        if (!live()) return; // #2933
        msg.textContent = `checked: ${j.results.length} hit${j.results.length === 1 ? "" : "s"}, ${j.errors.length} error${j.errors.length === 1 ? "" : "s"}`;
        loadCustomerExposure(caseId);
      })
      .catch((e) => {
        if (live()) msg.textContent = "failed: " + e.message;
      });
  }

  function renderFalsePositives(markers, redraw) {
    fpMarkers = markers || [];
    const el = document.getElementById("false-positive");
    // The global filter toolbar (search + exclude terms) scopes this panel too, same as the
    // Timeline/Findings/IOCs — matched against kind/ref/label/reason/note (see _fpMatchesSearch).
    const q = DfirTimelineView.search();
    // Most-recently-marked first, so a fresh mark-as-FP surfaces at the top instead of getting
    // buried at the bottom of a long list (markedAt is an ISO timestamp; unparsable sorts last).
    const sorted = [...fpMarkers].sort(
      (a, b) => (Date.parse(b.markedAt) || 0) - (Date.parse(a.markedAt) || 0),
    );
    const visible = sorted.filter(
      (m) =>
        (!q || _fpMatchesSearch(m, q)) &&
        !(
          DfirTimelineView.excludeTerms().length &&
          _fpMatchesExclude(m, DfirTimelineView.excludeTerms())
        ) &&
        (!fpReasonFilter || m.reason === fpReasonFilter),
    );
    // For event markers, prefer the human-readable label (the event description)
    // over the opaque event id stored as ref.
    el.innerHTML = visible.length
      ? visible
          .map((m) => {
            const shown = m.kind === "event" && m.label ? m.label : m.ref;
            return (
              `<div class="fp-marker-row">` +
              `<span class="fp-marker-kind">${esc(iocTypeLabel(m.kind))}</span>` +
              `<span class="fp-marker-ref">${esc(shown)}</span>` +
              // Two rule findings can have one title: the id says which one this mark is on (#4192).
              (m.findingId
                ? `<span class="finding-id-cell" title="This mark covers only the finding ${escAttr(m.findingId)}">${esc(m.findingId)}</span>`
                : "") +
              (m.reason
                ? `<span class="fp-marker-reason">${esc(m.reason)}</span>`
                : "") +
              (m.note
                ? `<span class="fp-marker-note">${esc(m.note)}</span>`
                : "") +
              `<button class="unfp-btn" data-id="${escAttr(m.id)}">un-mark</button></div>`
            );
          })
          .join("")
      : fpMarkers.length
        ? "<div data-safe-style='color:var(--text-muted)'>No false positives match the current filter.</div>"
        : "<div data-safe-style='color:var(--text-muted)'>Nothing marked false positive.</div>";
    const fpCountEl = document.getElementById("fpCount");
    if (fpCountEl) {
      fpCountEl.textContent =
        q || DfirTimelineView.excludeTerms().length || fpReasonFilter
          ? `(${visible.length} of ${fpMarkers.length})`
          : fpMarkers.length
            ? `(${fpMarkers.length})`
            : "";
    }
    // FP events are hidden from the timeline — re-render it with the new set. `redraw === false`
    // is DfirTimelineView's painter, whose action asks for `all` itself; see that module.
    // "soon": the case's own load, which shares one redraw with the other lists landing beside it.
    if (redraw === "soon" && typeof renderSoon === "function") renderSoon();
    else if (redraw !== false && DfirState.lastState())
      render(DfirState.lastState());
  }
  // Event ids the client confirmed as a false positive (hidden from the forensic timeline view).
  function fpEventIdSet() {
    return new Set(
      fpMarkers
        .filter((m) => m.kind === "event")
        .map((m) => String(m.ref).trim().toLowerCase()),
    );
  }
  // IOC VALUES the client confirmed as a false positive (an IOC marker's ref is the indicator value,
  // not its id — see fpBtn("ioc", i.value)) — used by the "Hide FP/no-intel" checkbox.
  function fpIocValueSet() {
    return new Set(
      fpMarkers
        .filter((m) => m.kind === "ioc")
        .map((m) => String(m.ref).trim().toLowerCase()),
    );
  }
  // The FINDING marks: the title, plus the finding's id when the mark is on a finding a rule wrote
  // (see fpBtn("finding", …) and buildFalsePositiveMarker on the server). Hidden from the
  // Findings panel the instant the mark succeeds, rather than waiting for the background AI
  // re-synthesis to actually drop it from state (which can take many seconds) — see
  // isFindingFalsePositive below, used where `sorted` is built.
  function fpFindingMarks() {
    return fpMarkers
      .filter((m) => m.kind === "finding")
      .map((m) => ({ ref: String(m.ref).trim().toLowerCase(), findingId: m.findingId }));
  }

  // fpMarkers is ONE page-level global, and four views derive their hidden sets from it: the
  // Findings panel (fpFindingMarks), the MITRE panel, the forensic timeline (fpEventIdSet) and
  // the IOC panel (fpIocValueSet). It had no case ownership (#937): a slow answer for case A that
  // landed after case B loaded installed A's markers over B and repainted B through them.
  // A finding the model wrote matches by partial title in both directions, so that needs no exact
  // collision; a finding a rule wrote needs its exact title (isFindingFalsePositive).
  //
  // THE OWNER IS THE PAGE'S ACTIVE CASE, decided at every commit — the same authority render()'s
  // stale guard uses (activeCaseId, set by dashboard-case-connect.js before any loader runs). A
  // first cut keyed ownership on "the latest caller" instead, and review showed why that is not
  // ownership at all: a false_positive_changed frame already queued on case A's closing socket
  // still fires A's handler after B is active (the switch closes the socket without detaching
  // onmessage), and a latest-caller rule made that late call the newest owner, cleared B, and
  // rejected B's own response. So:
  //
  //   • commitFalsePositives(caseId, markers) is the ONE path that installs markers from a
  //     response, and it refuses a case that is not on screen. Every writer goes through it —
  //     this loader, the mark and un-mark handlers, NSRL apply and whitelist apply — and a
  //     static test refuses any new bare renderFalsePositives(<response>) in those files.
  //   • loadFalsePositives refuses a case that is not active BEFORE it touches anything: no
  //     clear, no request, no ownership change. A case switch clears the global synchronously
  //     (the loaders run in the same tick as the per-case resets — runPanelLoaders drives every
  //     loader body synchronously, only the fetch lane is queued), so the new case renders
  //     unfiltered until its own markers land; a same-case refresh does not clear, so the panel
  //     stays filled until the newer answer replaces it. A generation per load makes the latest
  //     same-case answer win when two are in flight.
  //
  // A failed load for a new case therefore leaves it unfiltered — the safe direction: nothing
  // hidden, rather than hidden by another case's judgement.
  // #2933: a caller in another module passes the generation its request started in (falsePositiveGen()),
  // so an answer from before a cancel and a reopen of the same case installs nothing.
  function commitFalsePositives(caseId, markers, gen, redrawMode) {
    if (caseId !== activeCaseId) return; // a response for a case that is no longer on screen
    if (gen !== undefined && gen !== fpGen) return;
    renderFalsePositives(markers, redrawMode);
  }
  let fpLoadSeq = 0;
  let fpLoadedCaseId = null;
  // #2929: an un-mark or Save answer paints only in the generation it was sent in. It moves when an
  // owner changes (a cancel included), never on a same-case reload.
  let fpGen = 0, stGen = 0; // #2933: source trust has its own, so its first load drops no un-mark answer
  const falsePositiveGen = () => fpGen;
  const fpLive = (caseId, gen = fpGen) => () => gen === fpGen && fpOnScreen(caseId);
  // #2904: the panel's rows (and their un-mark buttons) are the previous case's too — blank, not
  // "Nothing marked", which would be a claim about this case before its answer.
  function clearFalsePositives(caseId) {
    fpGen++;
    fpLoadedCaseId = caseId;
    fpMarkers = [];
    const el = document.getElementById("false-positive");
    if (el) el.innerHTML = "";
    const countEl = document.getElementById("fpCount");
    if (countEl) countEl.textContent = "";
  }
  // #2915: a cancelled or failed case load (DfirPanelDefer.reset(null)) drops the three panels'
  // content and owners, so the next open — the same case included — clears and reads them again.
  function onFpReset(caseId) {
    if (caseId !== null) return onFpOpen(caseId);
    fpLoadSeq++, lpSeq++, stSeq++, stGen++;
    clearFalsePositives(null);
    clearCustomerExposure(null);
    lpCase = stCase = null;
    renderLearnedPatterns([]);
    renderSourceTrust(null);
    const msg = document.getElementById("sourceTrustMsg");
    if (msg) msg.textContent = "";
  }
  // #2940: another case opening retires, at the switch, each panel here still owned by another case —
  // its loader may never run for this one (customer exposure is a deferred panel), and an action from
  // the first visit to A must not paint after A -> B -> A. Each owner on its own: a reopen moves none.
  function onFpOpen(caseId) {
    if (fpLoadedCaseId !== caseId) fpLoadSeq++, clearFalsePositives(caseId);
    if (ceCase !== caseId) ceSeq++, clearCustomerExposure(caseId);
    if (lpCase !== caseId) lpSeq++, (lpCase = caseId), renderLearnedPatterns([]);
    if (stCase === caseId) return;
    stSeq++, stGen++, (stCase = caseId), renderSourceTrust(null);
    const msg = document.getElementById("sourceTrustMsg");
    if (msg) msg.textContent = "";
  }
  const fpListenReset = () =>
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onFpReset);
  function loadFalsePositives(caseId) {
    if (caseId !== activeCaseId) return; // a late frame from a closed socket, or a stale caller
    fpListenReset();
    const seq = ++fpLoadSeq;
    if (caseId !== fpLoadedCaseId) clearFalsePositives(caseId);
    fetch(`/cases/${caseId}/false-positive`)
      .then((r) => r.json())
      .then((markers) => {
        if (seq !== fpLoadSeq) return; // superseded by a newer load — ignore entirely
        commitFalsePositives(caseId, markers, undefined, "soon");
      })
      .catch(() => {});
  }

  // Learned dismissal patterns (#65): read-only view of the recurring reasoned dismissals that synthesis
  // uses to DOWN-WEIGHT (not exclude) new look-alike activity. Sorted by recurrence.
  const LP_REASON_LABEL = {
    "known-good-tool": "known-good tool",
    "authorized-test": "authorized test",
    "detection-misfire": "detection misfire",
    duplicate: "duplicate",
    other: "other",
  };
  function renderLearnedPatterns(patterns) {
    const wrap = document.getElementById("learnedPatternsWrap");
    const el = document.getElementById("learnedPatterns");
    if (!wrap || !el) return;
    const list = Array.isArray(patterns)
      ? patterns.slice().sort((a, b) => (b.count || 0) - (a.count || 0))
      : [];
    if (!list.length) {
      wrap.style.display = "none";
      el.innerHTML = "";
      return;
    }
    wrap.style.display = "";
    el.innerHTML = list
      .map(
        (p) =>
          `<div class="lp-row"><span class="lp-sig">${esc(p.signature || "")}</span>` +
          `<span class="fp-marker-reason">${esc(LP_REASON_LABEL[p.reason] || p.reason || "")}</span>` +
          `<span class="lp-count" title="Dismissed ${p.count}× on this case">×${Number(p.count) || 1}</span></div>`,
      )
      .join("");
  }
  // #2904: learned patterns and source trust follow the case on screen — a load for another case
  // clears the previous case's list at once, and only the newest answer for the case on screen paints.
  const fpOnScreen = (caseId) => caseId === activeCaseId;
  let lpCase = null;
  let lpSeq = 0;
  function loadLearnedPatterns(caseId) {
    if (!fpOnScreen(caseId)) return; // a late caller for a case the analyst has left
    fpListenReset();
    if (lpCase !== caseId) {
      lpCase = caseId;
      renderLearnedPatterns([]);
    }
    const seq = ++lpSeq;
    fetch(`/cases/${caseId}/learned-patterns`)
      .then((r) => (r.ok ? r.json() : []))
      .then((list) => seq === lpSeq && fpOnScreen(caseId) && renderLearnedPatterns(list))
      .catch(() => {});
  }

  // Source trust (#66): show each known source's default weight with an editable per-case override.
  let sourceTrustDefaults = {};
  function renderSourceTrust(payload) {
    sourceTrustDefaults = (payload && payload.defaults) || {};
    const overrides = (payload && payload.overrides) || {};
    const el = document.getElementById("sourceTrustList");
    if (!el) return;
    const keys = Object.keys(sourceTrustDefaults).sort(
      (a, b) =>
        sourceTrustDefaults[b] - sourceTrustDefaults[a] || a.localeCompare(b),
    );
    el.innerHTML = keys
      .map(
        (k) =>
          `<div class="st-row"><span class="st-name">${esc(k)}</span>` +
          `<span class="st-def" title="Built-in default">${sourceTrustDefaults[k].toFixed(2)}</span>` +
          `<input type="number" min="0" max="1" step="0.05" data-src="${escAttr(k)}" placeholder="${sourceTrustDefaults[k].toFixed(2)}" value="${overrides[k] != null ? overrides[k] : ""}" /></div>`,
      )
      .join("");
  }
  let stCase = null;
  let stSeq = 0;
  function loadSourceTrust(caseId) {
    if (!fpOnScreen(caseId)) return; // a late caller for a case the analyst has left
    fpListenReset();
    if (stCase !== caseId) {
      stGen++;
      stCase = caseId;
      renderSourceTrust(null); // the previous case's overrides must not be saved onto this one
      const msg = document.getElementById("sourceTrustMsg");
      if (msg) msg.textContent = "";
    }
    const seq = ++stSeq;
    fetch(`/cases/${caseId}/source-trust`)
      .then((r) => (r.ok ? r.json() : null))
      .then((p) => {
        if (p && seq === stSeq && fpOnScreen(caseId)) renderSourceTrust(p);
      })
      .catch(() => {});
  }

  // Event delegation for the dynamically-rendered mark-FP / un-mark buttons.

  // The FP reason filter, the source-trust save button and the delegated click block.
  function initExposureFp() {
    document
      .getElementById("fpReasonFilterSel")
      .addEventListener("change", function () {
        fpReasonFilter = this.value;
        renderFalsePositives(fpMarkers);
      });
    document
      .getElementById("sourceTrustSaveBtn")
      .addEventListener("click", function (e) {
        e.stopPropagation();
        const caseId = document.getElementById("caseId").value.trim();
        const msg = document.getElementById("sourceTrustMsg");
        if (!caseId) {
          msg.textContent = "open a case first";
          return;
        }
        const overrides = {};
        document
          .querySelectorAll("#sourceTrustList input[data-src]")
          .forEach((inp) => {
            const v = inp.value.trim();
            if (v !== "") {
              const n = Number(v);
              if (n >= 0 && n <= 1) overrides[inp.getAttribute("data-src")] = n;
            }
          });
        msg.textContent = "saving…";
        const gen = stGen, live = () => gen === stGen && fpOnScreen(caseId); // #2933: the source-trust generation
        fetch(`/cases/${caseId}/source-trust`, {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ overrides }),
        })
          .then((r) => {
            if (!r.ok) throw new Error("HTTP " + r.status);
            return r.json();
          })
          .then((p) => {
            if (!live()) return; // #2904/#2929: the analyst switched case, or cancelled and reopened it
            renderSourceTrust(p);
            msg.textContent = "saved — applies on next synthesis";
          })
          .catch((err) => {
            if (!live()) return;
            msg.textContent =
              "failed: " +
              err.message +
              " — restart the companion server if this 404s";
          });
      });
    document.addEventListener("click", (e) => {
      const caseId = document.getElementById("caseId").value.trim();
      if (!caseId) return;
      const mark = e.target.closest(".fp-btn");
      if (mark) {
        const kind = mark.dataset.kind,
          ref = mark.dataset.ref,
          label = mark.dataset.label;
        openFalsePositiveModal(kind, ref, label != null ? label : ref, [], null, mark.dataset.findingId);
        return;
      }
      const iocMerge = e.target.closest(".ioc-merge-btn");
      if (iocMerge) {
        const id = iocMerge.dataset.iocid;
        const cur = iocMerge.dataset.value;
        const type = iocMerge.dataset.ioctype;
        const candidates = dedupeIocsById(_lastRenderedIocs || [])
          .filter((i) => i.id !== id && i.type === type)
          .map((i) => ({ id: i.id, label: i.value }));
        openMergeModal(
          `Merge IOC "${cur}" into which ${type}?`,
          candidates,
          (into) =>
            fetch(`/cases/${caseId}/ioc-overrides/merge`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ from: id, into }),
            })
              .then((r) =>
                r.ok ? null : r.json().then((err) => Promise.reject(err.error)),
              )
              .then(() => {
                if (DfirState.lastState())
                  renderIocs(DfirState.lastState().iocs || []);
              }),
        );
        return;
      }
      const un = e.target.closest(".unfp-btn");
      if (un) {
        // What was un-marked, so the reversal can be recorded in the Investigation Log too —
        // symmetric with the mark action (#221). Read from the mark itself: its key can end in a
        // finding id (#4192). A mark no longer in the list is parsed from the key (`<kind>:<ref>`).
        const mid = un.dataset.id || "";
        const ci = mid.indexOf(":");
        const unMark = fpMarkers.find((m) => m.id === mid);
        const unKind = unMark ? unMark.kind : ci >= 0 ? mid.slice(0, ci) : "ioc";
        const unRef = unMark ? unMark.ref : ci >= 0 ? mid.slice(ci + 1) : mid;
        const live = fpLive(caseId);
        fetch(`/cases/${caseId}/false-positive/remove`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ id: un.dataset.id }),
        })
          .then((r) => {
            if (r.status === 404) return null; // #3882: already gone (stale tab, second analyst)
            if (!r.ok) throw new Error("HTTP " + r.status);
            return r.json();
          })
          .then((markers) => {
            if (markers === null) {
              // Nothing was un-marked: refresh the stale row away and post no audit comment.
              if (!live()) return;
              loadFalsePositives(caseId);
              document.getElementById("status").textContent = "already un-marked.";
              return;
            }
            if (live()) commitFalsePositives(caseId, markers); // #2929
            const tid = unKind === "ioc" ? qaResolveIocId(unRef, null) : unRef;
            qaAudit(caseId, unKind, tid, `un-marked false positive: ${unRef}`);
          })
          .catch(
            () =>
              (document.getElementById("status").textContent =
                "un-mark failed — restart the companion server."),
          );
      }
    });
  }

  window.initExposureFp = initExposureFp;
  window.ceAddTarget = ceAddTarget;
  window.ceAutosaveTargets = ceAutosaveTargets;
  window.ceRemoveTarget = ceRemoveTarget;
  window.fpEventIdSet = fpEventIdSet;
  window.fpFindingMarks = fpFindingMarks;
  window.fpIocValueSet = fpIocValueSet;
  window.loadCustomerExposure = loadCustomerExposure;
  window.loadFalsePositives = loadFalsePositives;
  window.commitFalsePositives = commitFalsePositives;
  window.falsePositiveGen = falsePositiveGen;
  window.loadLearnedPatterns = loadLearnedPatterns;
  window.loadSourceTrust = loadSourceTrust;
  window.renderFalsePositives = renderFalsePositives;
  window.runCustomerExposureCheck = runCustomerExposureCheck;
})();
