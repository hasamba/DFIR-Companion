// Search bar, time-range filter, scope controls and the modal wiring that sits with them
// (#415 tier 3).
//
// THE LARGEST WIRING-ONLY BLOCK IN THE FILE: 220 lines, nineteen statements, not one declaration
// and not one name anything outside calls. Three of the nineteen are self-calling IIFEs, which is
// the fifth, sixth and seventh in this PR — a `(function(){…})()` at module scope reads as
// deliberate and is the same load-time trap as any other DOM work in a <head> script.
//
// The enrichment guard that an earlier extraction left in the middle of this range did NOT come
// with it: it belongs to js/dashboard-enrichment.js and stays in the page.
(function () {
  function initSearchAndScope() {
    // --- Search bar + time-range filter listeners --------------------------------
    (function () {
      const gs = document.getElementById("globalSearch");
      const cs = document.getElementById("clearSearch");
      const ff = document.getElementById("filterFrom");
      const ft = document.getElementById("filterTo");
      const cfBtn = document.getElementById("clearFiltersBtn");
      const toggleBtn = document.getElementById("toggleSearchBar");
      const exIn = document.getElementById("excludeInput");
      const exChips = document.getElementById("excludeChips");
      const exClearBtn = document.getElementById("clearExcludeBtn");

      toggleBtn.addEventListener("click", () => {
        setSearchBarOpen(document.getElementById("searchFilterBar").hidden);
      });
      document
        .getElementById("closeSearchBar")
        .addEventListener("click", () => setSearchBarOpen(false));

      // Exclude filter (#216): each Enter (or comma) adds the current input as a new term; terms are
      // OR'd — a row is hidden if it matches ANY of them. A term may contain spaces (a phrase).
      renderExcludeChips();
      function addExcludeTerm(raw) {
        const term = raw.trim();
        if (!term) return;
        if (
          DfirTimelineView.excludeTerms().some(
            (t) => t.toLowerCase() === term.toLowerCase(),
          )
        )
          return; // no dupes
        setExcludeTerms([...DfirTimelineView.excludeTerms(), term]);
      }
      if (exIn) {
        exIn.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === ",") {
            e.preventDefault();
            addExcludeTerm(exIn.value);
            exIn.value = "";
          } else if (
            e.key === "Backspace" &&
            !exIn.value &&
            DfirTimelineView.excludeTerms().length
          ) {
            setExcludeTerms(DfirTimelineView.excludeTerms().slice(0, -1)); // Backspace on empty input pops the last chip
          } else if (e.key === "Escape") {
            exIn.value = "";
            exIn.dispatchEvent(new Event("input"));
            exIn.blur();
          }
        });
        exIn.addEventListener("input", () => {
          if (exClearBtn)
            exClearBtn.hidden =
              !exIn.value && DfirTimelineView.excludeTerms().length === 0;
        });
        exIn.addEventListener("blur", () => {
          if (exIn.value.trim()) {
            addExcludeTerm(exIn.value);
            exIn.value = "";
          }
        });
      }
      if (exChips) {
        exChips.addEventListener("click", (e) => {
          const btn = e.target.closest("button[data-i]");
          if (!btn) return;
          const i = parseInt(btn.dataset.i, 10);
          setExcludeTerms(
            DfirTimelineView.excludeTerms().filter((_, idx) => idx !== i),
          );
        });
      }
      if (exClearBtn)
        exClearBtn.addEventListener("click", () => {
          if (exIn) exIn.value = "";
          setExcludeTerms([]);
        });

      function applySearch() {
        DfirTimelineView.setSearch(gs.value);
      }
      window.applySearch = applySearch; // exposed for cross-section pivots (Login Graph "Open in Timeline")
      function applyTimeRange() {
        DfirTimelineView.setTimeWindow(
          utcInputToIso(ff.value),
          utcInputToIso(ft.value),
        );
      }

      gs.addEventListener("input", () => {
        clearTimeout(_searchDebounce);
        _searchDebounce = setTimeout(applySearch, 300);
      });
      gs.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
          if (gs.value) {
            gs.value = "";
            applySearch();
          } // first Esc clears the query…
          else {
            setSearchBarOpen(false);
            gs.blur();
          } // …a second one collapses the bar
        }
      });
      cs.addEventListener("click", () => {
        gs.value = "";
        applySearch();
        gs.focus();
      });

      ff.addEventListener("change", applyTimeRange);
      ft.addEventListener("change", applyTimeRange);
      cfBtn.addEventListener("click", () => {
        ff.value = "";
        ft.value = "";
        applyTimeRange();
      });

      // Press "/" to reveal + focus the search bar (when not already in a text field).
      document.addEventListener("keydown", (e) => {
        if (
          e.key === "/" &&
          document.activeElement.tagName !== "INPUT" &&
          document.activeElement.tagName !== "TEXTAREA"
        ) {
          e.preventDefault();
          setSearchBarOpen(true);
        }
      });
    })();

    // Per-section corroboration lens (#35): each title-bar select drives ONLY its own section, persisted
    // independently. (Replaces the former single global filter-bar control.)
    (function () {
      const wire = (id, get, set, rerender) => {
        const sel = document.getElementById(id);
        if (!sel) return;
        sel.value = String(get());
        sel.classList.toggle("active", get() > 1);
        sel.addEventListener("change", () => {
          const v = parseInt(sel.value, 10);
          set(v === 2 || v === 3 ? v : 0);
          sel.classList.toggle("active", get() > 1);
          rerender();
        });
      };
      wire(
        "corrobTimeline",
        () => DfirTimelineView.corrobTimeline(),
        (v) => {
          DfirTimelineView.setCorroboration("timeline", v);
          localStorage.setItem("dfir.corrob.timeline", String(v));
        },
        () => {},
      ); // the owner refreshes
      wire(
        "corrobIocs",
        () => DfirTimelineView.corrobIocs(),
        (v) => {
          DfirTimelineView.setCorroboration("iocs", v);
          localStorage.setItem("dfir.corrob.iocs", String(v));
        },
        () => {},
      );
      wire(
        "corrobFindings",
        () => DfirTimelineView.corrobFindings(),
        (v) => {
          DfirTimelineView.setCorroboration("findings", v);
          localStorage.setItem("dfir.corrob.findings", String(v));
        },
        () => {},
      );
      // Risk lens (#63) — dedicated handler (accepts tier 2/3/4, which `wire` doesn't).
      const riskSel = document.getElementById("riskIocs");
      if (riskSel) {
        riskSel.value = String(typeof riskIocsFilterValue === "function" ? riskIocsFilterValue() : 0);
        riskSel.classList.toggle("active", typeof riskIocsFilterValue === "function" && riskIocsFilterValue() > 0);
        riskSel.addEventListener("change", () => {
          const v = parseInt(riskSel.value, 10);
          if (typeof setRiskIocsFilter === "function") setRiskIocsFilter(v);
          
          riskSel.classList.toggle("active", typeof riskIocsFilterValue === "function" && riskIocsFilterValue() > 0);
          if (DfirState.lastState())
            renderIocs(DfirState.lastState().iocs || []);
        });
      }
    })();

    // IOC noise-reduction controls (#218-ish): sync initial UI state from the persisted preference
    // (the markup defaults all to ON, but a returning analyst may have turned one off) and wire each
    // checkbox's change event — the button ("Signal only") is handled in the delegated click listener
    // above since it's a toggle, not a native checkbox.
    (function () {
      const signalBtn = document.getElementById("iocSignalBtn");
      if (signalBtn) signalBtn.classList.toggle("active", showSignalIocsOnly);
      const noiseChk = document.getElementById("iocHideNoiseChk");
      if (noiseChk) {
        noiseChk.checked = hideFpNoIntel;
        noiseChk.addEventListener("change", () => {
          hideFpNoIntel = noiseChk.checked;
          localStorage.setItem("dfir.ioc.hideNoise", hideFpNoIntel ? "1" : "0");
          if (DfirState.lastState())
            renderIocs(DfirState.lastState().iocs || []);
        });
      }
      const sysPathChk = document.getElementById("iocHideSysPathsChk");
      if (sysPathChk) {
        sysPathChk.checked = hideSystemPaths;
        sysPathChk.addEventListener("change", () => {
          hideSystemPaths = sysPathChk.checked;
          localStorage.setItem(
            "dfir.ioc.hideSysPaths",
            hideSystemPaths ? "1" : "0",
          );
          if (DfirState.lastState())
            renderIocs(DfirState.lastState().iocs || []);
        });
      }
    })();

    document.getElementById("aiToggle").onclick = toggleAi;
    document.getElementById("applyScope").onclick = applyScope;
    // Mark an edit that has not been applied yet (a first Apply click can be eaten by Chrome's
    // open calendar, which then only closes) — see DfirScope.refreshPending.
    for (const id of ["scopeStart", "scopeEnd"])
      for (const ev of ["input", "change"])
        document.getElementById(id).addEventListener(ev, (e) => DfirScope.refreshPending(e.target));
    document.getElementById("clearScope").onclick = () => {
      document.getElementById("scopeStart").value = "";
      document.getElementById("scopeEnd").value = "";
      applyScope();
    };
    // Relative presets: window = [now − N hours, now]. WALL-CLOCK, and only wall-clock.
    //
    // These used to anchor on the newest EVENT in the case instead, on the reasoning that DFIR
    // evidence is historical and a real "last 24 hours" would usually select nothing. That reasoning
    // is sound and it still lost: "24h" has one ordinary meaning, an analyst reads it that way, and
    // a button that quietly means something else is a trap however carefully it is labelled — the
    // label was tried first (#738) and the surprise survived it. So the presets now agree with the
    // Velociraptor collection presets in analysis/veloTimeScope.ts, which have always meant the last
    // N hours from now, and the app has one definition of "24h" rather than two.
    //
    // The cost is real and deliberate: on a case whose evidence predates the window, a preset selects
    // nothing and the panels empty out. That is the honest answer to "show me the last 24 hours" for
    // a case where nothing happened in the last 24 hours. Type a window into the two date fields to
    // scope to when the evidence actually is.
    document.querySelectorAll(".scope-preset").forEach((btn) => {
      btn.onclick = () => {
        const hours = Number(btn.dataset.hours);
        const now = Date.now();
        document.getElementById("scopeStart").value = isoToUtcInput(
          new Date(now - hours * 3600_000).toISOString(),
        );
        document.getElementById("scopeEnd").value = isoToUtcInput(new Date(now).toISOString());
        applyScope();
      };
    });
    document.getElementById("synthesize").onclick = resynthesize;
    // The #secondOpinion button and the #secondOpinionPanel handler moved to their own feature
    // (js/dashboard-second-opinion.js, #415). They were never search-scope's — an earlier
    // extraction swept them in, and three of that feature's bindings stayed in the page to be
    // read from here by bare name.
    document.getElementById("anonToggle").onclick = openAnonModal;
    document.getElementById("anonSave").onclick = saveAnon;
    document.getElementById("anonCancel").onclick = () =>
      document.getElementById("anonOverlay").classList.remove("open");
    document.getElementById("anonCustAdd").onclick = addCustomEntity;
    document.getElementById("anonCustVal").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addCustomEntity();
      }
    });
    document.getElementById("anonOverlay").addEventListener("click", (e) => {
      if (e.target.id === "anonOverlay")
        document.getElementById("anonOverlay").classList.remove("open");
    });
  }

  // True from the click until the POST settles (#1800 triage). applyHeavyAiJobLock reads it: a jobs
  // push that lands before the server has registered the new job must not re-enable the button.
  let synthRequestInFlight = false;
  function resynthesizeInFlight() {
    return synthRequestInFlight;
  }

  // The press always forces a full provider run. When the pill already reads "up to date" (#4),
  // ask first. The pill's ai-idle class is the state js/dashboard-ai-status.js already derived —
  // both its pushed idle and its derived ai-state paint it — so this reads it, never re-derives it.
  const RESYNTH_UP_TO_DATE_CONFIRM =
    "Conclusions are already up to date. Run synthesis again anyway? This spends provider time.";

  // #2468: on an empty case the question above is wrong — there is nothing to be up to date WITH —
  // and the server then answers "nothing to synthesize". Only a loaded state that positively says
  // the forensic timeline is empty skips the question; the POST still goes, so the server's answer
  // stays the one the analyst reads. No state yet, or a search floor, is unknown, not empty.
  function forensicTimelineKnownEmpty() {
    const st = typeof DfirState !== "undefined" && DfirState.lastState ? DfirState.lastState() : null;
    if (!st || st.forensicTimelineTotalIsLowerBound) return false;
    if (typeof st.forensicTimelineTotal === "number") return st.forensicTimelineTotal === 0;
    return Array.isArray(st.forensicTimeline) && st.forensicTimeline.length === 0;
  }

  // A 409 whose body is not JSON carries no sentence of its own; this stands in for it (#2826).
  const REFUSED_UNREADABLE = "the server refused the request and gave no readable reason";

  function resynthesize() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    const pill = document.getElementById("aiStatus");
    if (pill && pill.className === "ai-idle" && !forensicTimelineKnownEmpty() && !confirm(RESYNTH_UP_TO_DATE_CONFIRM))
      return;
    // A second press superseded the first run, and the first request's 499 then read "synthesis
    // failed". The button stays off until this request settles.
    const button = document.getElementById("synthesize");
    synthRequestInFlight = true;
    if (button) button.disabled = true;
    const deep = !!document.getElementById("deepReasoning")?.checked;
    document.getElementById("status").textContent = deep
      ? "synthesizing (deep reasoning)…"
      : "synthesizing…";
    // #1675: paint the pill now rather than wait for the server's `analyzing` push. A dead socket
    // delivers no push, and the pill then kept "conclusions out of date" through the whole run.
    setAi(
      "analyzing",
      deep ? "synthesizing findings (deep reasoning)…" : "synthesizing findings…",
    );
    const ppg = typeof presidioPendingGen === "function" ? presidioPendingGen() : undefined; // #2933
    // #2937: the answer's status line and follow-up reads belong to this case open only.
    const live =
      typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.actionLive === "function"
        ? DfirPanelDefer.actionLive(caseId)
        : () => document.getElementById("caseId").value.trim() === caseId;
    const say = (text) => live() && (document.getElementById("status").textContent = text);
    fetch(`/cases/${caseId}/synthesize`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ deepReasoning: deep }),
    })
      .then(async (r) => {
        if (r.status === 409) {
          // #2826: a body can be read once. Every 409 is answered from this one read — a second
          // r.json() below turned "AI is off for this case" into "body stream already read".
          const body = await r.json().catch(() => ({ error: REFUSED_UNREADABLE }));
          if (body.error === "presidio_approval_required") {
            if (typeof setPresidioPending === "function")
              setPresidioPending(body.findings, caseId, ppg);
            say("synthesis held — Presidio found new values to review (see Anonymization)");
            return null;
          }
          // #2828: the duplicate-host gate is a hold too — say what to do, never the raw code.
          if (typeof hostMergeHold === "function" && hostMergeHold(r.status, body)) {
            say(hostMergeHoldText("synthesis", body));
            return null;
          }
          return body;
        }
        // 499: this run was superseded by a newer one, or cancelled from the jobs list. Neither is a
        // failure, so the status line must not say "synthesis failed".
        if (r.status === 499) {
          say("synthesis stopped — superseded by a newer run or cancelled");
          return null;
        }
        if (r.status === 423)
          return r.json().then((p) => {
            throw Object.assign(new Error(p.error || "Case is closed"), {
              locked: true,
            });
          });
        return r.json();
      })
      .then((p) => {
        if (!p || !live()) return; // handled above (409 presidio hold, 499 superseded), or a case left
        if (p.error) {
          say("synthesis failed: " + p.error);
          return;
        }
        // #1676: an empty forensic timeline runs nothing — say that, not "synthesized: 0 findings".
        document.getElementById("status").textContent = p.skipped
          ? p.message || "nothing to synthesize"
          : `synthesized: ${p.findings} findings, ${p.mitreTechniques} techniques` +
            (p.attackerPath ? ", attack path" : "") +
            (p.narrativeTimeline ? ", narrative" : "") +
            // #3696: a run with no rollback point says so.
            (p.backupWarning ? " — no backup was made: " + p.backupWarning : "");
        // refresh state in case the WS push was missed
        fetch(`/cases/${caseId}/state`)
          .then((r) => r.json())
          .then((st) => live() && render(st))
          .catch(() => {});
        loadSynthMeta(caseId);
      })
      .catch((e) => say("synthesis error: " + e.message))
      // Whatever the outcome — done, held by Presidio, case closed, failed — ask the case what the
      // pill should say, so the optimistic "synthesizing" above never outlives the run.
      .finally(() => {
        synthRequestInFlight = false;
        if (button) button.disabled = false;
        // Re-apply the shared lock rather than trust `false`: a deep pass or another synthesis may
        // hold the button now. loadJobs refreshes the list that lock reads.
        window.applyHeavyAiJobLock?.();
        window.loadJobs?.();
        refreshAiState(caseId, { now: true }); // the analyst's Synthesize: at once (#3620)
      });
  }

  // The 🧠 deep-reasoning box (#1468). Written by the page's /health poller. Only a provider that
  // ACTS on thinkingTokens (Anthropic, OpenRouter, Claude Code) earns the box; elsewhere it is
  // greyed out and unticked, and its tooltip names the provider that ignores it. The original tip
  // is stashed on first use so a settings reload that brings a supporting provider can put it back.
  // Lives here because this module owns the Synthesize click that reads the box.
  function setDeepReasoningCapability(supported, providerName) {
    const box = document.getElementById("deepReasoning");
    const label = document.getElementById("deepReasoningLabel");
    if (!box) return;
    box.disabled = !supported;
    if (!supported) box.checked = false;
    if (!label) return;
    if (!label.hasAttribute("data-tip-default"))
      label.setAttribute("data-tip-default", label.getAttribute("data-tip") || "");
    label.setAttribute(
      "data-tip",
      supported
        ? label.getAttribute("data-tip-default")
        : `Deep reasoning is not supported by the configured AI provider (${
            providerName || "none configured"
          }). It needs Anthropic, OpenRouter or Claude Code.`,
    );
  }

  window.initSearchAndScope = initSearchAndScope;
  window.setDeepReasoningCapability = setDeepReasoningCapability;
  // Published for the #1675 tests: the click is bound in initSearchAndScope, whose ~20 other
  // bindings need a whole page to run.
  window.resynthesize = resynthesize;
  window.resynthesizeInFlight = resynthesizeInFlight;
})();
