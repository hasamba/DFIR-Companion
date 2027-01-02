// Adversary Hints (#46) — which known actor's tradecraft the case's ATT&CK coverage resembles, and
// the hunt you can launch straight from a technique (#415 tier 3).
//
// IIFE-WRAPPED BECAUSE IT OWNS STATE: the last-fetched hint set and the debounce timer that
// coalesces reload requests. This is a CLASSIC script, so unwrapped those two `let`s would join the
// shared global lexical environment and be reachable by name from every other script on the page.
//
// NO INITIALIZER, and that is measured rather than assumed: nothing in this block runs at load, and
// nothing outside it binds one of these functions as the page parses. The per-technique hunt
// buttons are wired inside the renderer, at the point the rows are created, which is where they
// have to be.
(function () {
  // #1713: a debounced reload fires through the page's shared request cap
  // (js/case-load-progress.js), so a burst of them cannot fill the connection pool. Without that
  // module it runs at once, as before — a reload must never be dropped.
  const panelReload = (key, caseId, run) => {
    const clp = window.DfirCaseLoadProgress;
    return clp && typeof clp.runPanelReload === "function"
      ? clp.runPanelReload(key, caseId, run)
      : run();
  };
  // ── Adversary Hints (#46) ─────────────────────────────────────────────────────────────
  // Known ATT&CK groups ranked by technique overlap with the case — offline hypothesis fuel,
  // NOT attribution. Derived server-side (GET /cases/:id/adversary-hints) from the bundled MITRE
  // Groups dataset; re-derived (debounced) on each state change, like the phases panel.
  let adversaryHintsData = null;
  let adversaryHintsTimer = null;
  // Gap leads from the analyst's OWN attribution assertions (#1405): for an assertion whose label
  // is a known group's name/alias, the techniques that group is documented to use that this
  // case's graded evidence has not shown. Derived server-side (GET /cases/:id/attribution-gap-leads),
  // fetched beside the hints, rendered under them. Absent when there is no matching assertion.
  let gapLeadsData = null;
  // #3642: a failed read is neither "dataset not available" nor "no gap leads". Each read has its own
  // shared line (#adversaryHintsLoadErr, #gapLeadsLoadErr; js/dashboard-load-error.js), keeps this
  // case's last good answer and never another case's; only the newest read for the case on screen
  // paints (the #3502 sessions shape). hintsCase / gapCase: the case each cached answer belongs to.
  let hintsSeq = 0, hintsCase = null, hintsErrCase = null;
  let gapSeq = 0, gapCase = null, gapErrCase = null;
  const advLE = (fn, id, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn](id, ...a);
  const advRead = (u) =>
    typeof DfirLoadError !== "undefined"
      ? DfirLoadError.read(u)
      : fetch(u).then((r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })), () => ({ r: null, d: null }));
  const advOnScreen = (caseId) => {
    const shown = document.getElementById("caseId");
    return !shown || shown.value.trim() === caseId;
  };
  function onAdversaryReset(c) {
    if (c !== null) return;
    hintsSeq++, gapSeq++, (hintsErrCase = null), (gapErrCase = null);
    advLE("clear", "adversaryHintsLoadErr"), advLE("clear", "gapLeadsLoadErr");
  }
  function loadHintsRead(caseId) {
    const seq = ++hintsSeq;
    if (hintsErrCase !== caseId) (hintsErrCase = null), advLE("clear", "adversaryHintsLoadErr");
    advLE("busy", "adversaryHintsLoadErr");
    advRead(`/cases/${caseId}/adversary-hints`)
      .then((res) => {
        if (seq !== hintsSeq || !advOnScreen(caseId)) return;
        const d = res.d;
        if (res.r && res.r.ok && d && typeof d === "object" && Array.isArray(d.hints)) {
          (adversaryHintsData = d), (hintsCase = caseId), (hintsErrCase = null);
          advLE("clear", "adversaryHintsLoadErr");
        } else {
          const hasList = hintsCase === caseId;
          if (!hasList) (adversaryHintsData = null), (hintsCase = null);
          hintsErrCase = caseId;
          advLE("show", "adversaryHintsLoadErr", "the adversary hints", res, { hasList, panel: "adversaryHints", onRetry: () => loadHintsRead(caseId) });
        }
        renderAdversaryHints();
      })
      .catch(() => {});
  }
  function loadGapLeadsRead(caseId) {
    const seq = ++gapSeq;
    if (gapErrCase !== caseId) (gapErrCase = null), advLE("clear", "gapLeadsLoadErr");
    advLE("busy", "gapLeadsLoadErr");
    advRead(`/cases/${caseId}/attribution-gap-leads`)
      .then((res) => {
        if (seq !== gapSeq || !advOnScreen(caseId)) return;
        const d = res.d;
        if (res.r && res.r.ok && d && typeof d === "object" && Array.isArray(d.leads)) {
          (gapLeadsData = d), (gapCase = caseId), (gapErrCase = null);
          advLE("clear", "gapLeadsLoadErr");
        } else {
          const hasList = gapCase === caseId;
          if (!hasList) (gapLeadsData = null), (gapCase = null);
          gapErrCase = caseId;
          advLE("show", "gapLeadsLoadErr", "the attribution gap leads", res, { hasList, panel: "adversaryHints", onRetry: () => loadGapLeadsRead(caseId) });
        }
        renderAdversaryHints();
      })
      .catch(() => {});
  }
  function loadAdversaryHints(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function")
      DfirPanelDefer.onReset(onAdversaryReset);
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("adversaryHints", caseId)) return; // #2854 hidden: load on reveal
    loadHintsRead(caseId);
    loadGapLeadsRead(caseId);
  }
  function techniqueRow(n, support) {
    const u = n.url || attackUrl(n.id);
    const tech = u
      ? `<a href="${escAttr(u)}" target="_blank" rel="noopener" class="adv-next-tech">${esc(n.id)}</a>`
      : `<span class="adv-next-tech">${esc(n.id)}</span>`;
    const nm = n.name ? `<span class="adv-next-name">${esc(n.name)}</span>` : "";
    const ds =
      n.dataSources && n.dataSources.length
        ? `<div class="adv-next-ds" title="ATT&CK data sources — telemetry to hunt in for this technique">🔍 ${esc(n.dataSources.join(" · "))}</div>`
        : "";
    const huntBtn = `<button type="button" class="adv-next-hunt" data-act="huntForTechnique" data-id="${escAttr(n.id)}" title="Generate a Velociraptor VQL hunt for this technique (one AI call)">⌖ hunt this</button>`;
    return `<div class="adv-next-row">${tech}${nm}<span class="adv-next-tactic">${esc(n.tactic)}</span>${support || ""}${huntBtn}</div>${ds}`;
  }
  function gapLeadsHtml() {
    const g = gapCase !== null && advOnScreen(gapCase) ? gapLeadsData : null;
    if (!g || !g.leads.length) return "";
    const cards = g.leads
      .map((l) => {
        const rows = l.techniques.map((t) => techniqueRow(t, "")).join("");
        const more = l.total > l.techniques.length ? `<div class="adv-next-sub">… and ${esc(l.total - l.techniques.length)} more not shown</div>` : "";
        const head = `<div class="adv-card-head"><span class="adv-name">${esc(l.tier)} · ${esc(l.label)}</span><span class="adv-aliases">→ <a href="${escAttr(l.group.url)}" target="_blank" rel="noopener">${esc(l.group.id)} ${esc(l.group.name)}</a></span><span class="adv-score" title="${escAttr(l.basis)}">${esc(l.observedCount)} of ${esc(l.observedCount + l.total)} of the group's techniques shown in this case</span></div>`;
        const body = l.techniques.length
          ? `<div class="adv-next-list">${rows}</div>${more}`
          : `<div class="adv-next-sub">Every technique this group is documented to use is already shown in this case's graded evidence.</div>`;
        return `<div class="adv-card">${head}${body}<div class="adv-next-sub">${esc(l.caveat)}.</div></div>`;
      })
      .join("");
    return (
      `<div class="adv-next">` +
      `<div class="adv-next-h">⌖ Gap leads from your attribution assertions</div>` +
      `<div class="adv-next-sub">For each attribution assertion you recorded whose label is a known ATT&CK group, the techniques that group is documented to use that this case's graded evidence has <strong>not shown</strong> — not observed ≠ did not happen. Hunt leads from your own claim, never evidence of absence, never attribution.${g.unmatchedAssertions ? ` ${esc(g.unmatchedAssertions)} assertion${g.unmatchedAssertions === 1 ? " names no known group and is not" : "s name no known group and are not"} listed.` : ""}</div>` +
      cards +
      `</div>`
    );
  }
  function scheduleAdversaryHintsReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(adversaryHintsTimer);
    adversaryHintsTimer = setTimeout(() => panelReload("adversaryHints", caseId, () => loadAdversaryHints(caseId)), 800);
  }
  function renderAdversaryHints() {
    const el = document.getElementById("adversaryHints");
    if (!el) return;
    const d = hintsCase !== null && advOnScreen(hintsCase) ? adversaryHintsData : null;
    const caveat = `<div class="adv-caveat">⚠ ${esc((d && d.caveat) || "Statistical similarity based on technique overlap — not attribution.")}</div>`;
    // #3642: no hints for this case yet (a failed read, or the gap leads answered first) is not a
    // missing dataset; only a real answer with no groups says that.
    if (!d) {
      el.innerHTML = gapLeadsHtml();
      return;
    }
    if (!d.groupCount) {
      el.innerHTML =
        caveat +
        `<div class="adv-empty">Adversary-group dataset not available — run <code>npm run data:update-attack</code>.</div>`;
      return;
    }
    if (!d.caseTechniqueCount) {
      el.innerHTML =
        caveat +
        `<div class="adv-empty">No techniques identified yet — adversary hints need at least one ATT&CK technique.</div>` +
        gapLeadsHtml();
      return;
    }
    if (!d.hints || !d.hints.length) {
      el.innerHTML =
        caveat +
        `<div class="adv-empty">No group reaches the ${esc(d.minOverlap)}-technique overlap threshold across the case's ${esc(d.caseTechniqueCount)} identified technique${d.caseTechniqueCount === 1 ? "" : "s"}.</div>` +
        gapLeadsHtml();
      return;
    }
    const meta = `<div class="adv-meta">Top ${esc(d.hints.length)} of ${esc(d.groupCount)} groups · scored over ${esc(d.caseTechniqueCount)} case technique${d.caseTechniqueCount === 1 ? "" : "s"} · MITRE ATT&CK v${esc(d.attackVersion)} · <strong>bold</strong> = exact sub-technique match (stronger), dim = base-technique match</div>`;
    const cards = d.hints
      .map((h) => {
        const aliases =
          h.aliases && h.aliases.length
            ? `<span class="adv-aliases">aka ${esc(h.aliases.join(", "))}</span>`
            : "";
        const ratio = `${esc(h.overlapCount)} / ${esc(h.groupTechniqueCount)}`;
        const exactSet = new Set(h.exactTechniques || []);
        const exactBadge = h.exactCount
          ? `<span class="adv-exact" title="${escAttr(h.exactCount)} exact sub-technique match${h.exactCount === 1 ? "" : "es"} — the strong signal">${esc(h.exactCount)} exact</span>`
          : "";
        const techs = (h.overlapTechniques || [])
          .map((t) => {
            const u = attackUrl(t);
            const cls = exactSet.has(t)
              ? "adv-tech adv-tech-exact"
              : "adv-tech adv-tech-base";
            return u
              ? `<a href="${escAttr(u)}" target="_blank" rel="noopener" class="${cls}">${esc(t)}</a>`
              : `<span class="${cls}">${esc(t)}</span>`;
          })
          .join("");
        const desc = h.description
          ? `<div class="adv-desc">${esc(h.description)}</div>`
          : "";
        return (
          `<div class="adv-card">` +
          `<div class="adv-card-head">` +
          `<a href="${escAttr(h.url)}" target="_blank" rel="noopener" class="adv-name">${esc(h.id)} ${esc(h.name)}</a>` +
          aliases +
          `<span class="adv-score" title="${escAttr(h.overlapCount)} of the case's techniques overlap this group (${escAttr(h.exactCount)} exact sub-technique), of ${escAttr(h.groupTechniqueCount)} it is known to use">⊕ ${ratio}</span>` +
          exactBadge +
          `</div>` +
          desc +
          `<div class="adv-techs">${techs}</div>` +
          `</div>`
        );
      })
      .join("");
    // Adversary emulation (#121): the matched groups' techniques the case hasn't observed yet —
    // predictive hunt priorities. Only present when at least one group matched (server-derived).
    const next =
      d.nextTechniques && d.nextTechniques.length
        ? (() => {
            const matchedTotal = (d.hints || []).length;
            const rows = d.nextTechniques
              .map((n) => {
                const u = n.url || attackUrl(n.id);
                const tech = u
                  ? `<a href="${escAttr(u)}" target="_blank" rel="noopener" class="adv-next-tech">${esc(n.id)}</a>`
                  : `<span class="adv-next-tech">${esc(n.id)}</span>`;
                const nm = n.name
                  ? `<span class="adv-next-name">${esc(n.name)}</span>`
                  : "";
                const groupNames = (n.groups || [])
                  .map((g) => `${g.id} ${g.name}`)
                  .join(", ");
                const support = `<span class="adv-next-support" title="${escAttr(groupNames)}">${esc(n.groupCount)} of ${esc(matchedTotal)} matched groups</span>`;
                // Distinctiveness: lower global prevalence = rarer across ALL groups = more telling a signal.
                const pct =
                  typeof n.prevalence === "number"
                    ? Math.round(n.prevalence * 100)
                    : null;
                const rare =
                  pct === null
                    ? ""
                    : `<span class="adv-next-rare" title="Used by ${esc(pct)}% of all known groups — lower is more distinctive to this actor profile">${esc(pct)}% of groups</span>`;
                // "Where to look" hint, only when the dataset carries data sources (ATT&CK <v17 model).
                const ds =
                  n.dataSources && n.dataSources.length
                    ? `<div class="adv-next-ds" title="ATT&CK data sources — telemetry to hunt in for this technique">🔍 ${esc(n.dataSources.join(" · "))}</div>`
                    : "";
                // A targeted hunt: hand this technique to the AI Fleet-Hunts feature to generate a VQL query.
                const huntBtn = `<button type="button" class="adv-next-hunt" data-act="huntForTechnique" data-id="${escAttr(n.id)}" title="Generate a Velociraptor VQL hunt for this technique (one AI call)">⌖ hunt this</button>`;
                return `<div class="adv-next-row">${tech}${nm}<span class="adv-next-tactic">${esc(n.tactic)}</span>${rare}${support}${huntBtn}</div>${ds}`;
              })
              .join("");
            return (
              `<div class="adv-next">` +
              `<div class="adv-next-h">⌖ Likely next techniques — hunt priorities</div>` +
              `<div class="adv-next-sub">Techniques the matched groups above are known to use that this case hasn't observed yet, ranked by <strong>distinctiveness</strong> (how many matched groups use each × how rare it is across all groups) so generic tradecraft is filtered out — hypothesis fuel for focused hunting, not attribution or a forecast.</div>` +
              `<div class="adv-next-list">${rows}</div>` +
              `</div>`
            );
          })()
        : "";
    el.innerHTML =
      caveat + meta + `<div class="adv-list">${cards}</div>` + next + gapLeadsHtml();
  }

  // ATT&CK Mitigations (#178) moved to js/dashboard-derived-panels.js (#415 tier 3).

  // Adversary emulation (#121): turn a "likely next technique" into a runnable, fleet-wide
  // Velociraptor VQL hunt (one AI call). Results render in the Suggested Fleet Hunts panel below,
  // reusing its review + deploy flow. The technique name is looked up from the loaded data (not
  // passed through the inline handler) to avoid attribute-escaping pitfalls.
  // #3813: the hunt panel sits far below the adversary hints, so every outcome of "⌖ hunt this"
  // (a hunt, a refusal such as AI being off, a hold, a network error) scrolls there and is also
  // written on the panel's message line — never only into a panel the analyst cannot see.
  function revealHuntPanel() {
    const sec = document.getElementById("sec-velohunts");
    if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function showHuntError(msg, panel, text) {
    if (msg) msg.textContent = `error: ${text}`;
    if (panel)
      panel.innerHTML = `<div class="vhs-empty" data-safe-style="color:var(--sev-high)">error: ${esc(text)}</div>`;
    revealHuntPanel();
  }

  function huntForTechnique(techId, btn) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId || !techId) return;
    const info =
      ((adversaryHintsData && adversaryHintsData.nextTechniques) || []).find((n) => n.id === techId) ||
      ((gapLeadsData && gapLeadsData.leads) || []).flatMap((l) => l.techniques).find((n) => n.id === techId);
    const techniqueName = info && info.name ? info.name : "";
    const msg = document.getElementById("suggestHuntsMsg");
    const panel = document.getElementById("veloHuntSuggest");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "⌖ hunting…";
    }
    if (msg) msg.textContent = `generating a hunt for ${techId}… (one AI call)`;
    vhsSource = "technique"; // #157 adversary-emulation technique hunt
    fetch(`/cases/${caseId}/adversary-hints/hunt-technique`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ techniqueId: techId, techniqueName }),
    })
      .then((r) => r.json().then((j) => ({ ok: r.ok, status: r.status, j })))
      .then(({ ok, status, j }) => {
        if (globalThis.DfirCaseGone?.(caseId)) return;
        // A Presidio hold waits for the analyst — it is not a failure (#1782).
        if (!ok && typeof presidioHold === "function" && presidioHold(status, j)) {
          const held = presidioHoldText("Technique hunt");
          if (msg) msg.textContent = held;
          if (panel)
            panel.innerHTML = `<div class="vhs-empty" data-safe-style="color:var(--text-muted)">${esc(held)}</div>`;
          revealHuntPanel();
          return;
        }
        if (!ok || j.error) {
          showHuntError(msg, panel, j.error || "could not generate a hunt");
          return;
        }
        renderVeloHuntSuggest(j.suggestions || []);
        if (msg)
          msg.textContent = (j.suggestions || []).length
            ? `${j.suggestions.length} hunt${j.suggestions.length === 1 ? "" : "s"} for ${techId} — review below ↓`
            : `no hunt generated for ${techId}`;
        revealHuntPanel();
      })
      .catch((e) => globalThis.DfirCaseGone?.(caseId) || showHuntError(msg, panel, e.message))
      .finally(() => {
        if (btn) {
          btn.disabled = false;
          btn.textContent = "⌖ hunt this";
        }
      });
  }

  window.loadAdversaryHints = loadAdversaryHints;
  window.scheduleAdversaryHintsReload = scheduleAdversaryHintsReload;
  window.huntForTechnique = huntForTechnique;
})();
