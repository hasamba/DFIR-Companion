// The case's main evidence source (#2559): the line + override dropdown at the top of the Suggested
// Hunts panel, and the copy-ready hunt cards written in that source's query language.
//
// The server decides everything (GET/PUT /cases/:id/main-source; the hunt routes pick the language).
// This file only shows it:
//   - the line: "Main evidence source: CrowdStrike Falcon (14 of 15 evidence files) — hunts are
//     written in CrowdStrike Falcon CQL", or "Mixed evidence", with an Automatic / per-source / Mixed
//     dropdown. Changing it clears the shown hunts so the next press uses the new language;
//   - the language cards (fleet hunts and per-task playbook hunts): the AI-written query, Copy,
//     Regenerate and the "Ran it" control (#3222, dashboard-hunt-report.js), which records what the
//     analyst's own run found in the hunt-outcome ledger. There is NO deploy button — only Velociraptor VQL is deployable, and VQL hunts keep
//     their own cards in dashboard-hunts-jumps.js / dashboard-playbook.js, unchanged. A CQL card also
//     gets "Run in Falcon" when the server has the Next-Gen SIEM search set up (#2666,
//     dashboard-siem-search.js).
// Everything the server or the model sent is rendered through esc()/escAttr().
(function () {
  "use strict";

  const LANGUAGE_LABELS = {
    cql: "CrowdStrike Falcon CQL",
    "kql-device": "Defender / Sentinel KQL",
    "kql-cloud": "Sentinel KQL (sign-in and audit logs)",
    esql: "Elastic ES|QL",
    spl: "Splunk SPL",
    // #2667
    cbc: "Carbon Black Cloud search",
    "wazuh-dql": "Wazuh dashboard search",
    "s1-pq": "SentinelOne PowerQuery",
    xql: "Cortex XDR XQL",
    aql: "QRadar AQL",
  };

  let msState = null; // the last GET /cases/:id/main-source answer
  let fleetLangHunts = []; // fleet hunts in the main-source language, as shown
  let fleetNotes = []; // the fallback / no-language notes shown with them
  let pbLangHunts = []; // per-task playbook hunts in a non-VQL language

  const caseIdOf = () => {
    const el = document.getElementById("caseId");
    return el ? el.value.trim() : "";
  };

  function filesOf(ms, family) {
    const c = (ms.counts || []).find((x) => x.family === family);
    return c ? c.files : 0;
  }

  function labelOf(ms, family) {
    const f = (ms.families || []).find((x) => x.family === family);
    return f ? f.label : family;
  }

  function lineText(ms) {
    const mine = ms.override ? " (set by you)" : "";
    if (!ms.effective) return "No evidence in the forensic timeline yet — hunts default to Velociraptor VQL.";
    if (ms.effective === "mixed")
      return `Mixed evidence${mine} — no source has 70% of the evidence files, so each hunt uses the language of its own evidence.`;
    const lang = ms.language && ms.language.language ? ` — hunts are written in ${ms.language.label}` : "";
    return `Main evidence source: ${labelOf(ms, ms.effective)}${mine} (${filesOf(ms, ms.effective)} of ${ms.totalFiles} evidence files that reached the forensic timeline)${lang}.`;
  }

  function lineHtml(ms) {
    const sel = ms.override || "";
    const opt = (v, label) => `<option value="${escAttr(v)}"${v === sel ? " selected" : ""}>${esc(label)}</option>`;
    const options = [opt("", "Automatic"), ...(ms.families || []).map((f) => opt(f.family, f.label)), opt("mixed", "Mixed (per finding)")];
    const note = ms.language && ms.language.note ? `<div class="ms-note" data-safe-style="color:var(--text-muted)">${esc(ms.language.note)}</div>` : "";
    return (
      `<div class="ms-line" data-safe-style="font-size:12px;margin:4px 0 8px">` +
      `<span class="ms-text">${esc(lineText(ms))}</span> ` +
      `<label data-safe-style="margin-left:6px">Change main source <select id="mainSourceSelect" aria-label="Change the case's main evidence source">${options.join("")}</select></label>` +
      note +
      `</div>`
    );
  }

  // #2594: the playbook button names the main source's language. VQL text is today's, unchanged.
  const VQL_BUTTON = {
    text: "✨ Suggest Velociraptor hunts",
    title:
      "Ask the AI to suggest a Velociraptor hunt for each endpoint-related task — a fleet hunt, or a single-endpoint collection when the task is tied to one host (review the VQL before deploying)",
  };
  const BUTTON_WORDS = {
    cql: "Falcon",
    "kql-device": "KQL",
    "kql-cloud": "KQL",
    esql: "ES|QL",
    spl: "SPL",
    // #2667: the product name where the language has no short name analysts use, as "Falcon" for CQL.
    cbc: "Carbon Black",
    "wazuh-dql": "Wazuh",
    "s1-pq": "SentinelOne",
    xql: "XQL",
    aql: "AQL",
  };

  function playbookHuntButton(ms) {
    const lang = ms && ms.language && ms.language.language;
    if (lang && BUTTON_WORDS[lang])
      return {
        text: `✨ Suggest ${BUTTON_WORDS[lang]} queries`,
        title: `Ask the AI to write ${ms.language.label || LANGUAGE_LABELS[lang]} queries for the open playbook tasks they apply to — copy-ready; review each query before you run it`,
      };
    if (ms && ms.effective === "mixed")
      return {
        text: "✨ Suggest hunts",
        title:
          "Mixed evidence: each task uses the language of its finding's evidence; a task with no finding evidence falls back to Velociraptor VQL. Review each query before you run it.",
      };
    if (ms && ms.effective === "cloud-other")
      return {
        text: "✨ Suggest hunts",
        title:
          "Other cloud logs have no hunt query language yet, so this button writes no queries for them — use the Query Translator instead.",
      };
    return VQL_BUTTON;
  }

  // #2594: the Hunts panel title names the source: "Suggested Falcon hunts", "Suggested SPL hunts" …
  function huntsPanelTitle(ms) {
    const lang = ms && ms.language && ms.language.language;
    return lang && BUTTON_WORDS[lang] ? `Suggested ${BUTTON_WORDS[lang]} hunts` : "Suggested Fleet Hunts";
  }

  function renderPlaybookHuntButton() {
    const title = document.getElementById("veloHuntsTitle");
    if (title) title.textContent = huntsPanelTitle(msState);
    const btn = document.getElementById("pbHuntBtn");
    if (!btn) return;
    const b = playbookHuntButton(msState);
    btn.textContent = b.text;
    btn.title = b.title;
  }

  // #2594: the same value is edited in two places — the Hunts panel line and the Settings row. Both
  // render from the last CONFIRMED server answer (msState). A request generation drops any answer
  // that arrives after a newer request or a case switch; one write at a time, both selects disabled.
  let msCaseId = ""; // the case msState belongs to
  let msGen = 0; // bumped by every GET/PUT and case switch
  let msWriting = false;

  function optionsHtml(ms) {
    const sel = ms.override || "";
    const opt = (v, label) => `<option value="${escAttr(v)}"${v === sel ? " selected" : ""}>${esc(label)}</option>`;
    return [opt("", "Automatic"), ...(ms.families || []).map((f) => opt(f.family, f.label)), opt("mixed", "Mixed (per finding)")].join("");
  }

  function settingsText(ms) {
    const mine = ms.override ? " (set by you)" : "";
    if (!ms.effective) return "Main evidence source: Automatic — no evidence yet (Velociraptor VQL)";
    if (ms.effective === "mixed") return `Main evidence source: Mixed${mine} — each hunt uses its own evidence's language`;
    const lang = ms.language && ms.language.language ? ` — ${ms.language.label}` : "";
    return `Main evidence source: ${labelOf(ms, ms.effective)}${mine}${lang}`;
  }

  function renderSettingsMainSource(error) {
    const row = document.getElementById("caseMainSourceRow");
    if (!row) return;
    row.hidden = !msState;
    const text = document.getElementById("caseMainSourceCurrent");
    const sel = document.getElementById("caseMainSourceSelect");
    const msg = document.getElementById("caseMainSourceMsg");
    if (msg) msg.textContent = error || "";
    if (!msState) return;
    if (text) text.textContent = settingsText(msState);
    if (sel) {
      sel.innerHTML = optionsHtml(msState);
      sel.disabled = msWriting;
      sel.onchange = () => setMainSource(sel.value, "settings");
    }
  }

  function renderMainSourceLine(error) {
    renderPlaybookHuntButton();
    const el = document.getElementById("mainSourceLine");
    if (!el) return;
    if (!msState) {
      el.innerHTML = "";
      return;
    }
    el.innerHTML = lineHtml(msState);
    if (error) el.insertAdjacentHTML("beforeend", `<div data-safe-style="color:var(--sev-high)">${esc(error)}</div>`);
    const sel = document.getElementById("mainSourceSelect");
    if (sel) {
      sel.disabled = msWriting;
      sel.onchange = () => setMainSource(sel.value, "hunts");
    }
  }

  /** Both editors from the confirmed state; `origin` gets the error, if any. */
  function renderBoth(error, origin) {
    renderMainSourceLine(origin === "hunts" ? error : "");
    renderSettingsMainSource(origin === "settings" ? error : "");
  }

  function loadMainSource() {
    if (typeof loadSiemSearch === "function") loadSiemSearch(); // #2666: is the CQL Run button on?
    const caseId = caseIdOf();
    if (caseId !== msCaseId) {
      // A case switch: never show the old case's value while the new one loads.
      msState = null;
      msCaseId = caseId;
      msWriting = false;
      renderBoth();
    }
    if (!caseId) return Promise.resolve();
    // A write in flight owns the answer: a refresh now could read the pre-save value and win.
    if (msWriting) return Promise.resolve();
    const gen = ++msGen;
    return fetch(`/cases/${encodeURIComponent(caseId)}/main-source`)
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null)
      .then((j) => {
        if (gen !== msGen || caseIdOf() !== caseId) return; // a newer request or another case
        msState = j;
        renderBoth();
      });
  }

  function setMainSource(value, origin) {
    const caseId = caseIdOf();
    if (!caseId || msWriting) return;
    msWriting = true;
    ++msGen; // drops a GET that started before this write
    renderBoth();
    fetch(`/cases/${encodeURIComponent(caseId)}/main-source`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ override: value || null }),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, j })))
      .catch(() => ({ ok: false, j: {} }))
      .then(({ ok, j }) => {
        if (caseIdOf() !== caseId) return; // the analyst moved on; loadMainSource reset the state
        msWriting = false;
        if (!ok) {
          // A frozen case, a lost connection: show the saved value again, and the reason.
          renderBoth((j && j.error) || "could not change the main source", origin);
          return;
        }
        msState = j; // no GET can start during a write, so this answer is the newest
        renderBoth();
        // The shown hunts were written for the old language: clear them so the next press uses the new one.
        fleetLangHunts = [];
        fleetNotes = [];
        if (typeof resetVeloHuntSuggest === "function") resetVeloHuntSuggest();
        if (typeof loadPlaybook === "function") loadPlaybook(caseId);
      });
  }

  function cardHtml(h, idx, scope) {
    const sev = h.severity || "Medium";
    const sevColor = (typeof VHS_SEV_COLOR !== "undefined" && VHS_SEV_COLOR[sev]) || "#9aa4b2";
    const techs = (h.mitreTechniques || []).map((t) => `<span class="vhs-tech">${esc(t)}</span>`).join("");
    const cites = typeof citeFindings === "function" ? citeFindings(h.relatedFindingIds || []) : "";
    const label = LANGUAGE_LABELS[h.language] || h.language;
    const run = typeof siemRunButtonHtml === "function" ? siemRunButtonHtml(h) : ""; // #2666
    const open = typeof falconOpenLinkHtml === "function" ? falconOpenLinkHtml(h) : ""; // #2685
    const badge = (typeof siemBadge === "function" && siemBadge(h)) || "copy-ready";
    return (
      `<div class="vhs-card msh-card" data-scope="${escAttr(scope)}" data-idx="${idx}">` +
      `<div class="vhs-head"><span class="vhs-title">${esc(h.title)}</span>` +
      `<span class="vhs-sev" data-safe-style="background:${sevColor}22;color:${sevColor};border:1px solid ${sevColor}55">${esc(sev)}</span>` +
      `<span class="vhs-tech" title="${badge === "runnable" ? "Run it on CrowdStrike Next-Gen SIEM from here, or copy it" : "Copy-ready: run it in that tool yourself — it is never deployed"}">${esc(label)} · ${esc(badge)}</span></div>` +
      (h.rationale ? `<div class="vhs-rationale">${esc(h.rationale)}</div>` : "") +
      (cites ? `<div class="vhs-rationale" data-safe-style="color:var(--text-muted)">Cites: ${cites}</div>` : "") +
      (techs ? `<div class="vhs-techs">${techs}</div>` : "") +
      `<textarea class="vhs-vql msh-query" spellcheck="false" aria-label="${escAttr(label)} query">${esc(h.query)}</textarea>` +
      `<div class="vhs-actions"><button type="button" class="msh-copy">Copy query</button>${run}${open}` +
      `<button type="button" class="msh-regen" title="Ask the AI for a different ${escAttr(label)} hunt">↻ Regenerate</button></div>` +
      (typeof huntReportHtml === "function" ? huntReportHtml() : "") + // #3222 Ran it
      `</div>`
    );
  }

  function notesHtml(notes) {
    return (notes || []).map((n) => `<div class="vhs-caveat">${esc(n)}</div>`).join("");
  }

  // #3222: the hunt behind a language card, for the "Ran it" control.
  function cardHunt(card) {
    const idx = Number(card.dataset.idx);
    return card.dataset.scope === "pb" ? pbLangHunts[idx] : fleetLangHunts[idx];
  }

  function wireReport(root) {
    if (typeof wireHuntReport !== "function") return;
    wireHuntReport(root, ".msh-card", (card) => {
      const h = cardHunt(card) || {};
      const q = card.querySelector(".msh-query");
      return {
        query: q ? q.value : h.query,
        title: h.title,
        source: card.dataset.scope === "pb" ? "playbook" : "fleet",
        language: h.language,
        mitreTechniques: h.mitreTechniques || [],
      };
    });
  }

  function wireCopy(root) {
    if (typeof wireSiemRun === "function") wireSiemRun(root); // #2666: the CQL Run button
    wireReport(root); // #3222
    root.querySelectorAll(".msh-copy").forEach((b) => {
      b.onclick = (e) => {
        e.stopPropagation();
        const q = b.closest(".msh-card").querySelector(".msh-query");
        navigator.clipboard
          .writeText(q ? q.value : "")
          .then(() => {
            b.textContent = "Copied ✓";
            setTimeout(() => (b.textContent = "Copy query"), 1500);
          })
          .catch(() => (b.textContent = "copy failed"));
      };
    });
  }

  function postJson(url, body) {
    return fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })
      .then((r) => r.json().then((j) => ({ ok: r.ok, status: r.status, j })))
      .then(({ ok, status, j }) => {
        // A Presidio hold is a question for the analyst, not a failed regeneration (#1782).
        if (!ok && typeof presidioHold === "function" && presidioHold(status, j))
          throw Object.assign(new Error(presidioHoldText("Regeneration")), { held: true });
        if (!ok || j.error) throw new Error(j.error || "regenerate failed");
        return j;
      });
  }

  // Fleet hunts: appended under the VQL cards (or alone) in #veloHuntSuggest. Called with only `el`, it
  // re-appends the last set — a VQL card's regenerate re-renders #veloHuntSuggest and would drop it.
  function renderLanguageHunts(el, hunts, notes) {
    if (!el) return;
    if (hunts !== undefined) {
      fleetLangHunts = Array.isArray(hunts) ? hunts : [];
      fleetNotes = Array.isArray(notes) ? notes : [];
    }
    let block = el.querySelector(".msh-block");
    if (!fleetLangHunts.length && !fleetNotes.length) {
      if (block) block.remove();
      return;
    }
    if (!block) {
      block = document.createElement("div");
      block.className = "msh-block";
      el.appendChild(block);
    }
    const caveat = fleetLangHunts.length
      ? `<div class="vhs-caveat">⚠ AI-written queries in the case's main evidence source language — review each one, then copy it into that tool. They are never deployed from here. After you run one, mark what it found under the card so the next suggestions build on it.</div>`
      : "";
    block.innerHTML = notesHtml(fleetNotes) + caveat + `<div class="vhs-list">${fleetLangHunts.map((h, i) => cardHtml(h, i, "fleet")).join("")}</div>`;
    wireCopy(block);
    block.querySelectorAll(".msh-regen").forEach((b) => {
      b.onclick = () => regenFleet(Number(b.closest(".msh-card").dataset.idx), b, el);
    });
  }

  function regenFleet(idx, btn, el) {
    const cur = fleetLangHunts[idx];
    const caseId = caseIdOf();
    if (!cur || !caseId) return;
    const q = btn.closest(".msh-card").querySelector(".msh-query");
    btn.disabled = true;
    btn.textContent = "⏳ thinking…";
    postJson(`/cases/${encodeURIComponent(caseId)}/velociraptor/suggest-hunts`, {
      language: cur.language,
      excludeQuery: q && q.value.trim() ? q.value : cur.query,
    })
      .then((j) => {
        const next = (j.languageHunts || [])[0];
        if (next) fleetLangHunts = fleetLangHunts.map((h, i) => (i === idx ? next : h));
        renderLanguageHunts(el, fleetLangHunts, fleetNotes);
      })
      .catch((e) => {
        btn.disabled = false;
        btn.textContent = e.held ? e.message : "regen failed: " + e.message;
      });
  }

  // Playbook: the language cards sit under their task, beside any VQL card.
  function setPlaybookLanguageHunts(hunts) {
    pbLangHunts = Array.isArray(hunts) ? hunts : [];
  }

  function playbookLanguageHuntsHtml(taskId) {
    return pbLangHunts
      .map((h, i) => (h.taskId === taskId ? cardHtml({ ...h, relatedFindingIds: [] }, i, "pb") : ""))
      .join("");
  }

  function wirePlaybookLanguageHunts(container, rerender) {
    wireCopy(container);
    container.querySelectorAll('.msh-card[data-scope="pb"] .msh-regen').forEach((b) => {
      b.onclick = (e) => {
        e.stopPropagation();
        const idx = Number(b.closest(".msh-card").dataset.idx);
        const cur = pbLangHunts[idx];
        const caseId = caseIdOf();
        if (!cur || !caseId) return;
        const q = b.closest(".msh-card").querySelector(".msh-query");
        b.disabled = true;
        b.textContent = "⏳ thinking…";
        postJson(`/cases/${encodeURIComponent(caseId)}/playbook/suggest-hunts`, {
          taskId: cur.taskId,
          language: cur.language,
          excludeQuery: q && q.value.trim() ? q.value : cur.query,
        })
          .then((j) => {
            if (Array.isArray(j.languageSuggestions)) pbLangHunts = j.languageSuggestions;
            if (typeof rerender === "function") rerender();
          })
          .catch((err) => {
            b.disabled = false;
            b.textContent = err.held ? err.message : "regen failed: " + err.message;
          });
      };
    });
  }

  window.loadMainSource = loadMainSource;
  window.playbookHuntButton = playbookHuntButton;
  window.renderLanguageHunts = renderLanguageHunts;
  window.setPlaybookLanguageHunts = setPlaybookLanguageHunts;
  window.playbookLanguageHuntsHtml = playbookLanguageHuntsHtml;
  window.wirePlaybookLanguageHunts = wirePlaybookLanguageHunts;
})();
