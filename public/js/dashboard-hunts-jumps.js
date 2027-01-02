// AI-suggested Velociraptor hunts, and the cross-panel jump helpers — extracted from
// dashboard.html (issue #415, tier 3).
//
// Fourth block freed by measuring the spine rather than the section. The 1,145-line "Activity Log"
// banner has now yielded the kill chain (163), customer exposure and false positives (276) and
// this (236); what is left under it is 111 lines — the log itself, dfirFeatureUnavailable, and the
// facade-report table that names every stubbed feature.
//
// No initializer: nothing here runs at load. The jump helpers are called from links and from the
// hash router; doSuggestHunts from the toolbar button.
(function () {
  "use strict";

  function doSuggestHunts() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    const btn = document.getElementById("suggestHuntsBtn");
    const msg = document.getElementById("suggestHuntsMsg");
    const el = document.getElementById("veloHuntSuggest");
    if (btn) btn.disabled = true;
    if (msg) msg.textContent = "thinking… (one AI call over the findings)";
    // A leftover hold / error / "none proposed" message is stale the moment the analyst asks again
    // (e.g. after resolving Presidio); hunt cards already on screen stay until the new answer lands.
    if (el && !el.innerHTML.includes('class="vhs-card')) el.innerHTML = "";
    vhsSource = "fleet"; // #157 findings-driven hunts
    fetch(`/cases/${caseId}/velociraptor/suggest-hunts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, status: r.status, j })))
      .then(({ ok, status, j }) => {
        if (globalThis.DfirCaseGone?.(caseId)) return;
        // A Presidio hold waits for the analyst — it is not a failure (#1782).
        if (!ok && typeof presidioHold === "function" && presidioHold(status, j)) {
          if (msg) msg.textContent = "";
          el.innerHTML = `<div class="vhs-empty" data-safe-style="color:var(--text-muted)">${esc(presidioHoldText("Hunt suggestions"))}</div>`;
          return;
        }
        if (!ok || j.error) {
          if (msg) msg.textContent = "";
          el.innerHTML = `<div class="vhs-empty" data-safe-style="color:var(--sev-high)">error: ${esc(j.error || "could not generate hunts")} — restart the companion server if this 404s</div>`;
          return;
        }
        // #2559: hunts in the main-source language come back beside (or instead of) the VQL ones.
        const lang = j.languageHunts || [];
        const notes = j.notes || [];
        if ((j.suggestions || []).length || (!lang.length && !notes.length)) renderVeloHuntSuggest(j.suggestions || []);
        else el.innerHTML = "";
        if (typeof renderLanguageHunts === "function") renderLanguageHunts(el, lang, notes); // empty → renders nothing
        if (typeof loadMainSource === "function") loadMainSource(); // the line follows new evidence
        const n = (j.suggestions || []).length + lang.length;
        if (msg) msg.textContent = n ? `${n} hunt${n === 1 ? "" : "s"} proposed` : "";
      })
      .catch((e) => {
        if (globalThis.DfirCaseGone?.(caseId)) return;
        if (msg) msg.textContent = "";
        el.innerHTML = `<div class="vhs-empty" data-safe-style="color:var(--sev-high)">error: ${esc(e.message)}</div>`;
      })
      .finally(() => {
        if (btn) btn.disabled = false;
      });
  }

  // #3211: the VQL calls an artifact this case's server does not have. Kept, flagged, and Deploy waits
  // until the analyst edits the VQL (Velociraptor would refuse it at compile as written).
  function vhsArtifactFlagHtml(missing, idx) {
    return missing.length
      ? `<div class="vhs-artifact-flag" id="vhsArt${idx}">⚠ Artifact not on this server: ${missing.map(esc).join(", ")}. Velociraptor would refuse this hunt as written — edit the VQL to deploy it.</div>`
      : "";
  }

  function vhsDeployBtnHtml(missing, idx) {
    const label = "▶ Deploy hunt (all clients)";
    if (!veloEnabled)
      return `<button class="vhs-deploy" disabled title="Velociraptor API not configured — set the API config path in Settings → Integrations, then restart the server">${label}</button>`;
    return missing.length
      ? `<button class="vhs-deploy" data-idx="${idx}" data-artifact-blocked="1" disabled title="This VQL calls an artifact that is not on this Velociraptor server — edit the VQL to enable Deploy">${label}</button>`
      : `<button class="vhs-deploy" data-idx="${idx}" title="Launch this hunt across ALL enrolled Velociraptor clients">${label}</button>`;
  }

  function renderVeloHuntSuggest(suggestions) {
    const el = document.getElementById("veloHuntSuggest");
    if (!el) return;
    if (!suggestions.length) {
      el.innerHTML = `<div class="vhs-empty">No fleet-hunts proposed. The AI found nothing fleet-wide to hunt for — try after running synthesis so findings exist, or add more evidence.</div>`;
      return;
    }
    vhsFlat = [...suggestions].sort(
      (a, b) =>
        (VHS_SEV_RANK[a.severity] ?? 9) - (VHS_SEV_RANK[b.severity] ?? 9),
    );
    const ordered = vhsFlat;
    const caveat = `<div class="vhs-caveat">⚠ AI-generated VQL — review each query before deploying. Deploying launches a hunt across ALL enrolled endpoints.${veloEnabled ? "" : " The Velociraptor API is not configured, so Deploy is disabled — copy the VQL to run it yourself."}</div>`;
    const cards = ordered
      .map((s, idx) => {
        const sev = s.severity || "Medium";
        const sevColor = VHS_SEV_COLOR[sev] || "#9aa4b2";
        const sevBadge = `<span class="vhs-sev" data-safe-style="background:${sevColor}22;color:${sevColor};border:1px solid ${sevColor}55">${esc(sev)}</span>`;
        const techs = (s.mitreTechniques || [])
          .map((t) => {
            const u = attackUrl(t);
            return u
              ? `<a href="${escAttr(u)}" target="_blank" rel="noopener" class="vhs-tech">${esc(t)}</a>`
              : `<span class="vhs-tech">${esc(t)}</span>`;
          })
          .join("");
        const rationale = s.rationale
          ? `<div class="vhs-rationale">${esc(s.rationale)}</div>`
          : "";
        const cites = citeFindings(s.relatedFindingIds);
        const missing = Array.isArray(s.unknownArtifacts) ? s.unknownArtifacts : []; // #3211
        const artifactFlag = vhsArtifactFlagHtml(missing, idx);
        const deployBtn = vhsDeployBtnHtml(missing, idx);
        // Per-card regenerate (fleet hunts only — technique hunts come from the adversary panel's "hunt
        // this"): ask the AI for a DIFFERENT take when this VQL is bad/won't compile. Mirrors the playbook.
        const regenBtn =
          vhsSource === "fleet"
            ? `<button class="vhs-regen" data-idx="${idx}" title="Ask the AI for a different hunt for this finding (e.g. if this VQL won't compile)">↻ Regenerate</button>`
            : "";
        return (
          `<div class="vhs-card" data-vql="1" data-idx="${idx}">` +
          `<div class="vhs-head"><span class="vhs-title">${esc(s.title)}</span>${sevBadge}</div>` +
          rationale +
          (cites
            ? `<div class="vhs-rationale" data-safe-style="color:var(--text-muted)">Cites: ${cites}</div>`
            : "") +
          (techs ? `<div class="vhs-techs">${techs}</div>` : "") +
          artifactFlag +
          `<textarea class="vhs-vql" id="vhsQ${idx}" spellcheck="false">${esc(s.vql)}</textarea>` +
          `<div class="vhs-actions"><button class="vhs-copy" data-idx="${idx}">Copy VQL</button>${regenBtn}${deployBtn}${huntSnapshotToggleHtml("vhs-snapshot", idx, s.vql)}</div>` +
          (typeof huntReportHtml === "function" ? huntReportHtml() : "") + // #3222 Ran it
          `<div class="vhs-res" id="vhsRes${idx}"></div>` +
          `</div>`
        );
      })
      .join("");
    el.innerHTML = caveat + `<div class="vhs-list">${cards}</div>`;
    // Stash the titles for the deploy description (the textarea only holds VQL).
    el.querySelectorAll(".vhs-copy").forEach(
      (b) =>
        (b.onclick = () => {
          const q = document.getElementById("vhsQ" + b.dataset.idx);
          navigator.clipboard
            .writeText(q ? q.value : "")
            .then(() => {
              b.textContent = "Copied ✓";
              b.classList.add("copied");
              setTimeout(() => {
                b.textContent = "Copy VQL";
                b.classList.remove("copied");
              }, 1500);
            })
            .catch(() => {
              b.textContent = "copy failed";
            });
        }),
    );
    el.querySelectorAll(".vhs-deploy[data-artifact-blocked]").forEach((b) =>
      unblockDeployOnEdit(b, ordered[b.dataset.idx], el),
    );
    el.querySelectorAll(".vhs-deploy:not([disabled]), .vhs-deploy[data-artifact-blocked]").forEach(
      (b) =>
        (b.onclick = () => {
          const idx = b.dataset.idx;
          const q = document.getElementById("vhsQ" + idx);
          const title =
            (ordered[idx] && ordered[idx].title) || "DFIR fleet hunt";
          const mitre = (ordered[idx] && ordered[idx].mitreTechniques) || [];
          const caseId = document.getElementById("caseId").value.trim();
          launchHuntInto(
            q ? q.value : "",
            title,
            document.getElementById("vhsRes" + idx),
            b,
            { caseId, title, source: vhsSource, mitre, ...huntSnapshotCtx(el, "vhs-snapshot", idx) },
          ); // #157 record the deploy; #809 the analyst's live-snapshot choice rides along
        }),
    );
    el.querySelectorAll(".vhs-regen").forEach(
      (b) => (b.onclick = () => regenVeloHunt(b.dataset.idx, b)),
    );
    // #3222: a VQL run from the Velociraptor GUI is recorded like a deploy; the snapshot box rides along.
    if (typeof wireHuntReport === "function")
      wireHuntReport(el, ".vhs-card[data-vql]", (c) => huntVqlCardMeta(el, c, "vhsQ", "vhs-snapshot", ordered[c.dataset.idx], vhsSource));
  }

  // #3211: a card whose VQL calls an artifact the server lacks keeps Deploy disabled until the analyst
  // changes the VQL. The first change unblocks it for good — never re-disabled here, so a launch in
  // progress (which disables the button itself) is never overridden. Because the analyst MUST rewrite
  // this query, the live-snapshot box follows the edited VQL until they set it themselves — otherwise an
  // empty result from a rewritten pslist()/glob() query would be counted as a miss.
  function unblockDeployOnEdit(btn, sug, container) {
    const idx = btn.dataset.idx;
    const q = document.getElementById("vhsQ" + idx);
    if (!q || !sug) return;
    const original = String(sug.vql || "").trim();
    const box = container.querySelector && container.querySelector(`.vhs-snapshot[data-idx="${idx}"]`);
    if (box) box.addEventListener("change", () => (box.dataset.analystSet = "1"));
    q.oninput = () => {
      if (box && !box.dataset.analystSet && typeof vqlReadsLiveState === "function")
        box.checked = vqlReadsLiveState(q.value);
      if (!btn.dataset.artifactBlocked || q.value.trim() === original) return;
      delete btn.dataset.artifactBlocked;
      btn.disabled = false;
      btn.title = "Launch this hunt across ALL enrolled Velociraptor clients";
      const flag = document.getElementById("vhsArt" + idx);
      if (flag) flag.textContent = "⚠ VQL edited — check it no longer calls an artifact that is not on this server before deploying.";
    };
  }

  // Regenerate ONE fleet-hunt suggestion — asks the AI for a different VQL (excluding the current,
  // bad one), swaps it into vhsFlat, and re-renders. Mirrors the playbook hunt regen (#157 / #57).
  function regenVeloHunt(idx, btn) {
    const caseId = document.getElementById("caseId").value.trim();
    const cur = vhsFlat[idx];
    if (!caseId || !cur) return;
    const q = document.getElementById("vhsQ" + idx);
    const excludeVql = q && q.value.trim() ? q.value : cur.vql;
    const msg = document.getElementById("suggestHuntsMsg");
    const orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "⏳ thinking…";
    if (msg) {
      msg.style.color = "var(--text-muted)";
      msg.textContent = "regenerating one hunt… (one AI call)";
    }
    fetch(`/cases/${caseId}/velociraptor/suggest-hunts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ excludeVql }),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, status: r.status, j })))
      .then(({ ok, status, j }) => {
        if (globalThis.DfirCaseGone?.(caseId)) return;
        // A Presidio hold waits for the analyst — it is not a failure (#1782).
        if (!ok && typeof presidioHold === "function" && presidioHold(status, j)) {
          if (msg) {
            msg.style.color = "var(--text-muted)";
            msg.textContent = presidioHoldText("Hunt regeneration");
          }
          btn.disabled = false;
          btn.textContent = orig;
          return;
        }
        if (!ok || j.error) {
          if (msg) {
            msg.style.color = "var(--sev-high)";
            msg.textContent = "regen failed: " + (j.error || "unknown error");
          }
          btn.disabled = false;
          btn.textContent = orig;
          return;
        }
        const sugs = (j.suggestions || []).filter(Boolean);
        const replacement =
          sugs.find((s) => (s.vql || "").trim() !== excludeVql.trim()) ||
          sugs[0];
        if (!replacement) {
          if (msg) {
            msg.style.color = "var(--sev-high)";
            msg.textContent =
              "no alternative hunt generated — edit the VQL by hand";
          }
          btn.disabled = false;
          btn.textContent = orig;
          return;
        }
        vhsFlat[idx] = replacement;
        renderVeloHuntSuggest(vhsFlat); // re-render (vhsSource unchanged → regen buttons stay)
        if (typeof renderLanguageHunts === "function") renderLanguageHunts(document.getElementById("veloHuntSuggest")); // #2559 keep them
        if (msg) {
          msg.style.color = "var(--text-muted)";
          msg.textContent = "regenerated one hunt";
        }
      })
      .catch((e) => {
        if (msg) {
          msg.style.color = "var(--sev-high)";
          msg.textContent = "regen failed: " + e.message;
        }
        btn.disabled = false;
        btn.textContent = orig;
      });
  }

  // Scroll the timeline table to a row currently in the DOM and flash it (the reverse of the ring
  // sync). Returns true if the row was found on the visible page, false otherwise.
  function swLocateInTable(id) {
    const rows = document.querySelectorAll("#forensicTimeline .ev-row");
    for (const row of rows) {
      if (row.getAttribute("data-evid") === String(id)) {
        row.scrollIntoView({ behavior: "smooth", block: "center" });
        row.classList.remove("ev-flash");
        void row.offsetWidth; // restart the animation
        row.classList.add("ev-flash");
        setTimeout(() => row.classList.remove("ev-flash"), 1600);
        return true;
      }
    }
    return false;
  }

  // Reset the forensic-timeline VIEW filters (severity / source / starred / search / time range) so a
  // targeted event can't be hidden. Used by jumpToEvent when the event isn't on the current page —
  // only called when the row is genuinely hidden, so a no-filter view is left untouched.
  // The analyst's "clear filters", now one commit and one redraw. The facets are a separate owner
  // so they are cleared alongside; everything else belongs to DfirTimelineView.
  function resetTimelineViewFilters() {
    DfirFacets.sources.showAll();
    _srcMenuSig = "";
    DfirFacets.origins.showAll();
    _originMenuSig = "";
    DfirFacets.hosts.showAll();
    _hostMenuSig = "";
    DfirTimelineView.clearFilters();
    forgetPersistedExcludeTerms();
  }
  // Both filter-clearing paths drop the exclude terms, so both must drop the saved copy.
  function forgetPersistedExcludeTerms() {
    try {
      localStorage.setItem("dfir.excludeTerms", "[]");
    } catch {}
  }

  // Filter the forensic timeline to EXACTLY a set of event ids (e.g. every event behind a Timeline
  // Anomaly bucket) so the analyst sees all of them, not just the first. Clears other view filters
  // first, expands the section, scrolls it into view. The view's severity floor, the ⊕ corroboration
  // lens, Hide trusted and Hide out-of-scope survive, as they do for jumpToEvent (#1658); renderEvIdFilterChip says how
  // many rows each holds back (#2065).
  function filterTimelineToEventIds(ids, label) {
    const list = (ids || []).map(String).filter(Boolean);
    if (!list.length) return;
    DfirFacets.sources.showAll();
    _srcMenuSig = "";
    DfirFacets.origins.showAll();
    _originMenuSig = "";
    DfirFacets.hosts.showAll();
    _hostMenuSig = "";
    // ONE paint, with the id filter already committed. This used to reset (two full renders, both
    // showing the filter it had just cleared) and only apply the ids on a third.
    DfirTimelineView.filterToEventIds(list, label);
    forgetPersistedExcludeTerms(); // cleared in memory; must not return on reload
    const sec = document.getElementById("sec-timeline");
    if (sec) {
      sec.classList.remove("collapsed");
      sec.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }
  function clearEvIdFilter() {
    DfirTimelineView.clearEventIds();
  }
  // Render (or hide) the chip that shows the active "only these N events" filter + a Clear button.
  function renderEvIdFilterChip(shown, _total) {
    const el = document.getElementById("evIdFilterChip");
    if (!el) return;
    if (!DfirTimelineView.eventIdFilterActive()) {
      el.style.display = "none";
      el.innerHTML = "";
      return;
    }
    const n = DfirTimelineView.eventIdCount();
    el.style.display = "";
    el.innerHTML =
      `<span data-safe-style="color:var(--accent)">⧉ Showing ${shown} of ${n} event${n !== 1 ? "s" : ""} in this group` +
      `${DfirTimelineView.eventIdLabel() ? " — " + esc(DfirTimelineView.eventIdLabel()) : ""}` +
      `${shown < n ? evIdHeldBackText() : ""}</span>` +
      ` <button type="button" data-act="clearEvIdFilter" data-safe-style="margin-left:8px;font-size:11px;background:var(--border-color);border:none;color:var(--text-primary);border-radius:3px;padding:2px 8px;cursor:pointer" title="Clear this filter and show the whole timeline">✕ Clear, show all</button>`;
  }

  // Why the chip shows fewer rows than the filter names (#2065). The id filter keeps the lenses
  // jumpToEvent keeps (#1658) — the view's severity floor, the ⊕ corroboration lens, Hide trusted
  // (#2561) and Hide out-of-scope (#3344) — so it counts, per cause, the ids each one holds back, plus the ids not in
  // the loaded part of the timeline (#1916). A row is attributed to the first lens that hides it.
  // Returns escaped HTML, or "".
  function evIdHeldBackText() {
    const loaded = new Map((DfirState.lastFt() || []).map((e) => [String(e.id), e]));
    const counts = { floor: 0, corrob: 0, trusted: 0, oos: 0, missing: 0 };
    for (const id of DfirTimelineView.eventIdNames() || []) {
      const ev = loaded.get(String(id));
      const reason = ev ? timelineLensReason(ev) : "missing";
      if (reason) counts[reason]++;
    }
    const parts = [];
    if (counts.floor) {
      parts.push(`${counts.floor} ${lensFloorText()} (${LENS_FIX.floor} to see them)`);
    }
    if (counts.corrob) parts.push(`${counts.corrob} hidden by the ⊕ corroboration lens (${LENS_FIX.corrob} to see them)`);
    if (counts.trusted) parts.push(`${counts.trusted} from trusted sources (${LENS_FIX.trusted} to see them)`);
    if (counts.oos) parts.push(`${counts.oos} on out-of-scope hosts (${LENS_FIX.oos} to see them)`);
    if (counts.missing) parts.push(`${counts.missing} not in the loaded part of the timeline (search for them to see them)`);
    return parts.length ? " · " + esc(parts.join("; ")) : "";
  }

  // Reveal a forensic event by id and scroll+flash it — used by the Evidence panel's supporting-event
  // links. The timeline is PAGINATED and FILTERABLE, so the target row may not be in the DOM: expand
  // the section, and if the row isn't on the current page, clear the view filters that could hide it,
  // page to where it lands, re-render, then locate.
  //
  // Lenses survive that reset: the dashboard view's severity floor and the corroboration lens
  // (#1658), and the analyst's Hide trusted (#2561) and Hide out-of-scope (#3344) toggles. The page is counted in the list the renderer shows under them, not in the raw list —
  // otherwise every row they drop before the event pushes the jump to a later page. When one of
  // them hides the event, the jump REFUSES and says which lens to change: it does not switch the
  // analyst's view or lens for them, and it does not clear their filters for nothing.
  //
  // A server search answer on screen holds only the matches (#1663), so neither "is it here?" nor
  // "which page?" can be answered from it. The jump clears the search and finishes once the whole
  // timeline has come back — see jumpThroughSearchClear. `missing` is the re-run's message for an
  // event the whole timeline does not hold; a direct jump stays silent there, as it always has.
  function jumpToEvent(id, missing) {
    id = String(id);
    if (typeof DfirTimelineSearch !== "undefined" && DfirTimelineSearch.cancelAfterClear) {
      DfirTimelineSearch.cancelAfterClear(); // the newest jump wins, even one that lands at once
    }
    // Reveal, not just expand: the Executive and Report views hide the whole section while still
    // showing panels that link into it (the Narrative Timeline rail, the Playbook), and a row found
    // inside a display:none section flashes where nobody can see it. revealSection shows the one
    // section and leaves the analyst's view as it is, as the cockpit's stage cards do.
    if (typeof revealSection === "function") revealSection("sec-timeline");
    else {
      const sec = document.getElementById("sec-timeline");
      if (sec) sec.classList.remove("collapsed");
    }
    if (swLocateInTable(id)) return; // already on the current page
    if (searchedSubsetShown()) {
      jumpThroughSearchClear(id);
      return;
    }
    if (!(DfirState.lastFt() || []).some((e) => String(e.id) === id)) {
      if (typeof missing === "string" && missing) showToast(missing, "warn");
      return; // not in the in-scope timeline
    }
    const lensBlock = timelineLensHiding(id);
    if (lensBlock) {
      showToast(lensBlock, "warn");
      return;
    }
    // Counted BEFORE the reset: the sort is not a filter, so the reset leaves the order alone, and
    // the lenses read here are the two the reset leaves on.
    // Read fresh at each use rather than held in a local. The cached value was correct — nothing
    // between these lines replaces it — but the no-stale-snapshot gate cannot see that through
    // this module's IIFE wrapper, and "do not hold a snapshot across a refresher" is the rule it
    // enforces. Obeying it costs two extra reads and removes the question.
    const page = timelineJumpPage(
      sortTimelineEvents((DfirState.lastFt() || []).slice()),
      id,
      tlPageSize,
      timelineLensKeeps(),
    );
    resetTimelineViewFilters(); // unhide it if a filter excluded it
    if (page >= 0) tlPage = page; // page the event lands on
    _tlKeepPage = true; // don't let the re-render reset the page
    renderTimelineEvents(DfirState.lastFt() || []);
    swLocateInTable(id);
  }

  function searchedSubsetShown() {
    return typeof DfirTimelineSearch !== "undefined" && !!DfirTimelineSearch.showingSearchedSubset
      && DfirTimelineSearch.showingSearchedSubset();
  }

  // Clear the search ALONE, then jump again once the unfiltered timeline has painted (#1663). The
  // other filters stay until the re-run has checked the view's floor and lens against the whole
  // timeline, so a jump those refuse (#1658) leaves them as the analyst set them. An event already
  // in the matches is checked now, before the reload. The re-run is dropped if the analyst changed
  // a filter while the reload was out: the render's filter key moves, and jumping would clear
  // their new choice.
  function jumpThroughSearchClear(id) {
    const inMatches = (DfirState.lastFt() || []).some((e) => String(e.id) === id);
    const lensBlock = inMatches ? timelineLensHiding(id) : "";
    if (lensBlock) {
      showToast(lensBlock, "warn");
      return;
    }
    DfirTimelineView.clearSearch(); // starts the unfiltered reload
    const key = _tlFilterKey;
    DfirTimelineSearch.afterUnfilteredPaint(
      () => {
        if (_tlFilterKey === key) jumpToEvent(id, inMatches ? JUMP_PAST_LOADED : JUMP_NOT_IN_TIMELINE);
      },
      () => showToast(JUMP_RELOAD_FAILED, "warn"),
    );
  }
  const JUMP_PAST_LOADED =
    "That event is past the part of the timeline the dashboard loads without a search. Search for it to see it.";
  const JUMP_NOT_IN_TIMELINE = "That event is not in the forensic timeline.";
  const JUMP_RELOAD_FAILED =
    "The timeline could not be reloaded without the search, so the jump did not reach the event. Try again.";

  // The rows the surviving lenses let through, as renderTimelineEvents applies them — or null when
  // none is on. The corroboration count reads every source: that is what the reset leaves the
  // Sources facet at. Hide trusted (#2561) and Hide out-of-scope (#3344) survive the reset too:
  // they are the analyst's own toggles, and a jump never flips them.
  function timelineLensKeeps() {
    const floor = timelineViewFloor();
    const corrob = DfirTimelineView.corrobTimeline();
    const trusted = trustedLensOn();
    const oos = outOfScopeLensOn();
    if (!floor && !(corrob > 1) && !trusted && !oos) return null;
    return (e) =>
      (!floor || viewMeetsMinSev(e.severity, e)) &&
      (!(corrob > 1) || realSourceCount(e.sources) >= corrob) &&
      (!trusted || !isTrustedRow(e.id)) &&
      (!oos || !isOutOfScopeAsset(e.asset));
  }
  function trustedLensOn() {
    return typeof trustedRowsHidden === "function" && typeof isTrustedRow === "function" && trustedRowsHidden();
  }
  function outOfScopeLensOn() {
    return typeof outOfScopeRowsHidden === "function" && typeof isOutOfScopeAsset === "function" && outOfScopeRowsHidden();
  }
  function timelineViewFloor() {
    const view = DfirState.activeView();
    return (view && view.filters && view.filters.minSeverity) || null;
  }
  // Which surviving lens hides an event: "floor", "corrob", "trusted", "oos", or "" when none does.
  // Trusted is tested before out-of-scope, as the renderer counts a row both hide as trusted. ONE test and
  // ONE set of phrases shared by jumpToEvent's refusal and the id-filter chip (#2065), so the two
  // can never disagree about why a row is hidden or what to change.
  function timelineLensReason(ev) {
    const floor = timelineViewFloor();
    if (floor && !viewMeetsMinSev(ev.severity, ev)) return "floor";
    const corrob = DfirTimelineView.corrobTimeline();
    if (corrob > 1 && realSourceCount(ev.sources) < corrob) return "corrob";
    if (trustedLensOn() && isTrustedRow(ev.id)) return "trusted";
    if (outOfScopeLensOn() && isOutOfScopeAsset(ev.asset)) return "oos";
    return "";
  }
  // Raw text — the chip escapes it; the toast is text.
  function lensFloorText() {
    const view = DfirState.activeView();
    const name = view && view.name ? `"${view.name}"` : "the active";
    return `below the ${name} dashboard view's ${timelineViewFloor()}+ floor`;
  }
  const LENS_FIX = {
    floor: "switch to a view without a severity floor, e.g. Analyst,",
    corrob: 'set the timeline\'s ⊕ lens to "any"',
    trusted: "turn off Hide trusted in the timeline heading",
    oos: "turn off Hide out-of-scope in the timeline heading",
  };
  const capitalize = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  // Why the event cannot be shown, in the analyst's words — or "" when it can.
  function timelineLensHiding(id) {
    const ev = (DfirState.lastFt() || []).find((e) => String(e.id) === id);
    const reason = ev ? timelineLensReason(ev) : "";
    if (reason === "floor") {
      return `That event is ${ev.severity || "unrated"}, ${lensFloorText()}. ${capitalize(LENS_FIX.floor)} to see it.`;
    }
    if (reason === "corrob") {
      return `That event has fewer than ${DfirTimelineView.corrobTimeline()} corroborating sources, so the timeline's ⊕ corroboration lens hides it. ${capitalize(LENS_FIX.corrob)} to see it.`;
    }
    if (reason === "trusted") {
      return `That event is from a source you marked ours / responder, so Hide trusted hides it. ${capitalize(LENS_FIX.trusted)} to see it.`;
    }
    if (reason === "oos") {
      return `That event is on ${ev.asset}, which is out of scope, so Hide out-of-scope hides it. ${capitalize(LENS_FIX.oos)} to see it.`;
    }
    return "";
  }

  function jumpToEventFromHash() {
    const m = /^#event=(.+)$/.exec(location.hash);
    if (m) jumpToEvent(decodeURIComponent(m[1]));
  }

  // Jump from a timeline event's finding link to that finding in the Findings section,
  // expanding the section if collapsed, then scroll + flash it (reuses the ev-flash animation).
  function jumpToFinding(fid) {
    const sec = document.getElementById("sec-findings");
    if (sec) sec.classList.remove("collapsed");
    const target = [...document.querySelectorAll("#findings .finding")].find(
      (div) => div.getAttribute("data-fid") === fid,
    );
    if (!target) return;
    target.scrollIntoView({ behavior: "smooth", block: "center" });
    target.classList.remove("ev-flash");
    void target.offsetWidth; // restart the animation
    target.classList.add("ev-flash");
    setTimeout(() => target.classList.remove("ev-flash"), 1600);
  }

  function jumpToTrackedItem(sectionId, selector, attribute, id) {
    const sec = document.getElementById(sectionId);
    if (sec) sec.classList.remove("collapsed");
    const target = [...document.querySelectorAll(selector)].find(
      (element) => element.getAttribute(attribute) === String(id),
    );
    if (!target) return;
    target.scrollIntoView({ behavior: "smooth", block: "center" });
    target.classList.remove("ev-flash");
    void target.offsetWidth;
    target.classList.add("ev-flash");
    setTimeout(() => target.classList.remove("ev-flash"), 1600);
  }

  function jumpToHypothesis(id) {
    jumpToTrackedItem("sec-hypotheses", "#hypList .hyp", "data-id", id);
  }

  function jumpToQuestion(id) {
    jumpToTrackedItem(
      "sec-questions",
      "#keyQuestions .qrow",
      "data-question-id",
      id,
    );
  }

  window.clearEvIdFilter = clearEvIdFilter;
  window.doSuggestHunts = doSuggestHunts;
  window.filterTimelineToEventIds = filterTimelineToEventIds;
  window.jumpToEvent = jumpToEvent;
  window.jumpToEventFromHash = jumpToEventFromHash;
  window.jumpToFinding = jumpToFinding;
  window.jumpToHypothesis = jumpToHypothesis;
  window.jumpToQuestion = jumpToQuestion;
  window.renderEvIdFilterChip = renderEvIdFilterChip;
  window.renderVeloHuntSuggest = renderVeloHuntSuggest;
})();
