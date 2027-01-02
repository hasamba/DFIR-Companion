// Four server-derived panels that share one shape (#415 tier 3).
//
// Beacon candidates (#82), evidence gaps (#9), playbook match (#230) and ATT&CK mitigations. Each
// is the same five things: a data cache, a debounce timer, a load(caseId), a schedule…Reload() and
// a render() — the shape js/dashboard-anomalies.js and js/dashboard-sessions.js already use.
//
// ONE MODULE RATHER THAN FOUR, and it is a judgement call worth stating. The repo's convention is
// one module per feature, and these are four features. But they are 12, 42, 60 and 89 lines; four
// files would mean four registrations, four manifest rows and four sets of gates for panels that
// are loaded together by the same fan-out, refreshed by the same WS event, and read-only in the
// same way. Split them if any one of them grows a real interaction surface.
//
// Their state is inside the closure. In a CLASSIC script a top-level `let` joins the shared global
// lexical environment, so unwrapped these caches would still be reachable by name from every other
// script — the measurement that picked these four found ZERO of their bindings read from outside,
// and wrapping is what keeps that true.
//
// No initializer: none of them wires anything at load. The page calls load…() when a case opens.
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

  // #3642: a failed read is not an empty result (the #3502 rule, js/dashboard-load-error.js). Every
  // read below goes through one of these: only the newest read paints, and only for the case on
  // screen; a failure keeps this case's rows and says so in the panel's own line with Retry; a
  // failure before this case has any rows blanks the panel, so another case's rows are never shown
  // as this case's "last successful load". Without the helper a failure still keeps or blanks — it
  // never paints the empty text. The sessions shape (js/dashboard-sessions.js), once per read.
  const loadErr = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn](...a);
  const readJson = (u) => (typeof DfirLoadError !== "undefined"
    ? DfirLoadError.read(u)
    : fetch(u).then(r => r.json().then(d => ({ r, d }), () => ({ r, d: null })), () => ({ r: null, d: null })));
  const caseOnScreen = (caseId) => {
    const shown = document.getElementById("caseId");
    return !shown || shown.value.trim() === caseId;
  };
  // opts: { key, err, what, ok(d), apply(d, caseId), blank(), reload(caseId) }; key is the panel's
  // js/dashboard-panel-defer.js key. Returns { run(caseId, url), owner() }.
  function panelLoader(opts) {
    let seq = 0, owner = null, errCase = null;
    const clearErr = () => { errCase = null; loadErr("clear", opts.err); };
    // A cancelled case load (reset to null) leaves nothing loading, so no error line either.
    const onReset = (caseId) => { if (caseId === null || caseId !== errCase) clearErr(); };
    function failed(caseId, res) {
      if (owner !== caseId) { owner = null; opts.blank(); }
      errCase = caseId;
      loadErr("show", opts.err, opts.what, res, {
        hasList: owner === caseId,
        panel: opts.key,
        onRetry: () => { if (caseOnScreen(caseId)) opts.reload(caseId); },
      });
    }
    function run(caseId, url) {
      if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function") DfirPanelDefer.onReset(onReset);
      const mine = ++seq;
      if (errCase !== null && errCase !== caseId) clearErr(); // A's line is not B's
      loadErr("busy", opts.err);
      return readJson(url).then(res => {
        if (mine !== seq || !caseOnScreen(caseId)) return;
        const d = res.r && res.r.ok ? res.d : null;
        if (!(d && typeof d === "object" && opts.ok(d))) return failed(caseId, res);
        owner = caseId;
        clearErr();
        opts.apply(d, caseId);
      }).catch(() => {});
    }
    return { run, owner: () => owner };
  }

  // ── Beacon Candidates (#82) ───────────────────────────────────────────────────────────
  // Periodic outbound channels (source → dest:port) whose inter-arrival jitter is low enough to
  // look like a C2 callback. Derived server-side (GET /cases/:id/beacon-candidates) from the
  // network events; a hunting lead, NOT a verdict. Worst-first (High, then external, then most
  // regular). #3391: each row names its owning process and the number of hosts that contact the
  // destination, and says why it is High (bad reputation, or public and rare) or Medium.
  // #3411: a row with no recorded source host makes rarity unproven ("public, source not recorded").
  const BEACON_REASON = {
    "bad-reputation": "bad reputation",
    "public-rare": "public, rare",
    "public-common": "public, common",
    "public-unproven": "public, source not recorded",
    internal: "internal",
  };
  const blankPanel = (id) => { const el = document.getElementById(id); if (el) el.innerHTML = ""; };
  let beaconsData = [];
  let beaconsTimer = null;
  const beaconsLoad = panelLoader({
    key: "beacons", err: "beaconsLoadErr", what: "the beacon candidates",
    ok: Array.isArray,
    apply: (b) => { beaconsData = b; renderBeacons(); },
    blank: () => { beaconsData = []; blankPanel("beacons"); },
    reload: (caseId) => loadBeacons(caseId),
  });
  function loadBeacons(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("beacons", caseId)) return; // #2854 hidden: load on reveal
    beaconsLoad.run(caseId, `/cases/${caseId}/beacon-candidates`);
  }
  function scheduleBeaconsReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(beaconsTimer);
    beaconsTimer = setTimeout(() => panelReload("beacons", caseId, () => loadBeacons(caseId)), 800);
  }
  function renderBeacons() {
    const el = document.getElementById("beacons");
    if (!el) return;
    if (!beaconsData.length) { el.innerHTML = "<span data-safe-style='color:var(--text-muted)'>No periodic outbound channels detected in the network events.</span>"; return; }
    const rows = beaconsData.map(b => {
      const dest = (b.destPort !== undefined && b.destPort !== null) ? `${esc(b.destIp)}:${esc(b.destPort)}` : esc(b.destIp);
      const when = (b.firstSeen !== b.lastSeen) ? `${esc(b.firstSeen)} → ${esc(b.lastSeen)}` : esc(b.firstSeen || "(undated)");
      const sevColor = KC_SEV_COLOR[b.severity] || "var(--border-color)";
      const reason = BEACON_REASON[b.severityReason];
      const proc = b.processName ? esc(b.processName) : "<span data-safe-style='color:var(--text-muted)'>not recorded</span>";
      const hosts = Number.isFinite(b.hostCount) ? esc(b.hostCount) : "—";
      return `<tr>` +
        `<td><span class="sev-${esc(b.severity)}" data-safe-style="color:${sevColor};font-weight:bold">${esc(b.severity)}</span>${b.external ? " <span data-safe-style='color:var(--text-muted);font-size:10px'>ext</span>" : ""}` +
        `${reason ? `<div data-safe-style="color:var(--text-muted);font-size:10px">${esc(reason)}</div>` : ""}</td>` +
        `<td>${esc(b.source)}</td>` +
        `<td>${proc}</td>` +
        `<td><code>${dest}</code></td>` +
        `<td title="distinct hosts in the forensic timeline that contact this destination on any port">${hosts}</td>` +
        `<td title="median interval between connections">~${esc(b.intervalSeconds)}s</td>` +
        `<td title="interval jitter (median absolute deviation as % of the median interval) — lower is more beacon-like">±${esc(b.jitterSeconds)}s (${esc(b.jitterPct)}%)</td>` +
        `<td>${esc(b.eventCount)}</td>` +
        `<td data-safe-style="color:var(--text-muted);font-size:11px">${when}</td>` +
        `</tr>`;
    }).join("");
    el.innerHTML =
      `<div data-safe-style="color:var(--text-muted);font-size:11px;margin-bottom:6px">Regular traffic is a lead. Check the destination and the process.<button type="button" class="q-tip" aria-label="About beacon candidates" data-tip="Periodic traffic is a hunting lead, not a verdict — legitimate software also polls on a timer. Confirm the destination reputation and the owning process."></button></div>` +
      `<div class="vql-result-wrap" tabindex="0" role="region" aria-label="Beacon candidates"><table class="vql-result"><thead><tr>` +
      `<th>Severity</th><th>Source</th><th>Process</th><th>Destination</th><th>Hosts</th><th>Interval</th><th>Jitter</th><th>Events</th><th>When</th>` +
      `</tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  // Evidence gaps (investigation-guidance #9): what the case is MISSING — uncovered kill-chain phases
  // (each with a where-to-collect directive), silent windows, and lookalike-actor next moves. GET
  // /cases/:id/known-unknowns returns the SAME structured items the synthesis prompt consumes.
  let evidenceGapsData = [];
  let evidenceGapsTimer = null;
  const evidenceGapsLoad = panelLoader({
    key: "evidenceGaps", err: "evidenceGapsLoadErr", what: "the evidence gaps",
    ok: (j) => Array.isArray(j.items),
    apply: (j) => { evidenceGapsData = j.items; renderEvidenceGaps(); },
    blank: () => { evidenceGapsData = []; blankPanel("evidenceGaps"); },
    reload: (caseId) => loadEvidenceGaps(caseId),
  });
  function loadEvidenceGaps(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("evidenceGaps", caseId)) return; // #2854 hidden: load on reveal
    evidenceGapsLoad.run(caseId, `/cases/${caseId}/known-unknowns`);
  }
  function scheduleEvidenceGapsReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(evidenceGapsTimer);
    evidenceGapsTimer = setTimeout(() => panelReload("evidenceGaps", caseId, () => loadEvidenceGaps(caseId)), 800);
  }
  // The server writes "used by 4 lookalike group(s)", and the AI prompt reads that same text, so only the screen gets the plural.
  const egLabel = (label) => String(label || "").replace(/(\d+) lookalike group\(s\)/g, (_, n) => `${n} lookalike group${n === "1" ? "" : "s"}`);
  function renderEvidenceGaps() {
    const el = document.getElementById("evidenceGaps");
    if (!el) return;
    const items = evidenceGapsData || [];
    if (!items.length) { el.innerHTML = "<div class='eg-empty'>No evidence gaps flagged yet — surfaced once the case has a Critical/High finding (run Synthesize).</div>"; return; }
    // Deploy a collect directive only for a KNOWN case host (short-host match) when Velociraptor is
    // configured — reuses the #8 .collect-deploy button + its global delegated click handler.
    const knownHosts = new Set(((DfirState.lastState() && DfirState.lastState().forensicTimeline) || []).map(e => egShortHost(e.asset)).filter(Boolean));
    const collectBtn = (c) => {
      if (!c || !c.host) return "";
      const what = c.logSource || c.artifact || "";
      const summary = `collect ${esc(what)}${what ? " " : ""}from ${esc(c.host)}`;
      // #3312: the window rides on the button; if the helper is missing, a windowed request is not
      // offered as one click (it would collect all time) and the rest of the page still renders.
      const collectWindowAttrs = typeof veloCollectWindowAttrs === "function" ? veloCollectWindowAttrs(c) : null;
      const windowOk = collectWindowAttrs !== null || !(c.windowStart && c.windowEnd);
      const deployable = veloEnabled && windowOk && knownHosts.has(egShortHost(c.host));
      const btn = deployable
        ? `<button class="collect-deploy" data-host="${escAttr(c.host)}" data-artifact="${escAttr(c.artifact || "")}" data-logsource="${escAttr(c.logSource || "")}"${collectWindowAttrs || ""} title="Launch this collection on ${escAttr(c.host)} via Velociraptor">Collect on ${esc(c.host)}</button>`
        : `<span class="collect-manual" title="${veloEnabled ? 'Host not seen in this case — collect manually' : 'Velociraptor API not configured — collect manually'}">manual collection</span>`;
      return `<span class="eg-collect"><span class="eg-what">${summary}</span> ${btn}</span>`;
    };
    el.innerHTML = "<div class='eg-list'>" + items.map(it => {
      if (it.kind === "silence_gap") {
        return `<div class="eg-item eg-gap"><span class="eg-kind">Silent window</span><span class="eg-label">${esc(egLabel(it.label))}</span><br><a class="eg-gaplink" data-act="jumpToGaps">See Timeline Gaps →</a></div>`;
      }
      if (it.kind === "likely_next_technique") {
        return `<div class="eg-item eg-next"><span class="eg-kind">Likely next</span><span class="eg-label">${esc(egLabel(it.label))}</span></div>`;
      }
      if (it.kind === "yield_gap") {
        // Source-yield gap (investigation-guidance #10): a source that was collected but yielded nothing,
        // or a telemetry type with no detector to corroborate it — a blind spot, not a clean source.
        return `<div class="eg-item eg-yield"><span class="eg-kind">Blind spot</span><span class="eg-label">${esc(egLabel(it.label))}</span></div>`;
      }
      if (it.kind === "playbook_step") {
        // Unobserved playbook step (#230): the case follows a published chain but never evidenced
        // this stage — a sharper gap than an uncovered tactic, and it carries the same directive.
        const collects = (it.collect || []).map(collectBtn).join("");
        const ref = (it.playbook && it.playbook.reference)
          ? ` <a class="eg-gaplink" href="${escAttr(it.playbook.reference)}" target="_blank" rel="noopener">playbook source ↗</a>`
          : "";
        return `<div class="eg-item eg-playbook"><span class="eg-kind">Unobserved playbook step</span><span class="eg-label">${esc(egLabel(it.label))}</span>${ref}${collects}</div>`;
      }
      const collects = (it.collect || []).map(collectBtn).join("");
      return `<div class="eg-item"><span class="eg-kind">Uncovered phase</span><span class="eg-label">${esc(egLabel(it.label))}</span>${collects}</div>`;
    }).join("") + "</div>";
  }

  // Cloud Coverage (#1063): what each imported CloudTrail/GCP/Azure/M365/Workspace upload can and
  // cannot answer — GET /cases/:id/cloud-coverage returns the SAME structured summary (items +
  // read-time absence caveats) the synthesis prompt's cloud-coverage block consumes.
  let cloudCoverageData = { items: [], caveats: [] };
  // The AWS account weaknesses (#2560), GET /cases/:id/cloud-weaknesses: a block under the table.
  let cloudWeaknessData = { read: false, items: [], limits: [] };
  let cloudCoverageTimer = null;
  // #3642: two reads, two error lines. Until this case's coverage is read the table is not drawn
  // (never "No cloud audit-log uploads"), and weaknesses show only under the case they belong to.
  const NO_WEAKNESSES = { read: false, items: [], limits: [] };
  const cloudCoverageLoad = panelLoader({
    key: "cloudCoverage", err: "cloudCoverageLoadErr", what: "the cloud coverage",
    ok: (j) => Array.isArray(j.items),
    apply: (j) => { cloudCoverageData = { items: j.items, caveats: Array.isArray(j.caveats) ? j.caveats : [] }; renderCloudCoverage(); },
    blank: () => { cloudCoverageData = { items: [], caveats: [] }; renderCloudCoverage(); },
    reload: (caseId) => loadCloudCoverage(caseId),
  });
  const cloudWeaknessLoad = panelLoader({
    key: "cloudCoverage", err: "cloudWeaknessLoadErr", what: "the AWS account weaknesses",
    ok: (j) => typeof j.read === "boolean" && Array.isArray(j.items),
    apply: (j, caseId) => {
      cloudWeaknessData = { read: j.read, items: j.items, limits: Array.isArray(j.limits) ? j.limits : [], caseId };
      renderCloudCoverage();
    },
    blank: () => { cloudWeaknessData = NO_WEAKNESSES; renderCloudCoverage(); },
    reload: (caseId) => loadCloudCoverage(caseId),
  });
  function loadCloudCoverage(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("cloudCoverage", caseId)) return; // #2854 hidden: load on reveal
    cloudCoverageLoad.run(caseId, `/cases/${caseId}/cloud-coverage`);
    cloudWeaknessLoad.run(caseId, `/cases/${encodeURIComponent(caseId)}/cloud-weaknesses`);
  }
  // Every value here is from the evidence (a bucket is named by whoever made it): esc / escAttr only.
  function renderCloudWeaknesses() {
    const w = cloudWeaknessData;
    if (!w.read || !caseOnScreen(w.caseId)) return "";
    const cite = (c) => `<span class="cw-cite">${esc(c.role)} <code>${esc(c.eventId)}</code> at ${esc(c.time)} ` +
      `<a class="cw-st" data-act="superTimelineAt" data-time="${escAttr(c.time)}" title="Show the records at this second in the super-timeline">records at this second →</a></span>`;
    const items = w.items.length
      ? w.items.map(it => `<li class="cw-item"><strong>${esc(it.title)}</strong> — account <code>${esc(it.account || "not recorded")}</code>` +
          `${it.bucket !== undefined ? `, bucket <code>${esc(it.bucket)}</code>` : ""}` +
          `<div data-safe-style="font-size:11px">${esc(it.detail)}</div>` +
          `<div data-safe-style="font-size:11px;color:var(--text-muted)">Record: ${(it.cites || []).map(cite).join("; ")}</div></li>`).join("")
      : `<li>None of the checks matched the CloudTrail records read so far.</li>`;
    const limits = w.limits.map(l => `<div>${esc(l)}</div>`).join("");
    const csv = w.caseId ? ` <a href="/cases/${escAttr(encodeURIComponent(w.caseId))}/cloud-weaknesses.csv" download>CSV</a>` : "";
    return `<div class="cc-weaknesses" data-safe-style="margin-top:12px"><h3 data-safe-style="font-size:13px;margin:0 0 4px">Account weaknesses (AWS)${csv}</h3>` +
      `<ul data-safe-style="margin:0;padding-left:18px">${items}</ul>` +
      `<div class="cc-weakness-limits" data-safe-style="margin-top:6px;font-size:11px;color:var(--text-muted)">${limits}</div></div>`;
  }
  function scheduleCloudCoverageReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(cloudCoverageTimer);
    cloudCoverageTimer = setTimeout(() => panelReload("cloudCoverage", caseId, () => loadCloudCoverage(caseId)), 800);
  }
  const CC_PROVIDER_LABEL = { "aws-cloudtrail": "AWS CloudTrail", gcp: "GCP", azure: "Azure", m365: "M365", "google-workspace": "Google Workspace" };
  function renderCloudCoverage() {
    const el = document.getElementById("cloudCoverage");
    if (!el) return;
    const { items, caveats } = cloudCoverageData;
    const ownerCase = cloudCoverageLoad.owner();
    if (ownerCase === null || !caseOnScreen(ownerCase)) { el.innerHTML = renderCloudWeaknesses(); return; }
    if (!items.length) { el.innerHTML = "<span data-safe-style='color:var(--text-muted)'>Import CloudTrail, GCP, Azure, M365 or Workspace logs to see which questions they can answer.</span>" + renderCloudWeaknesses(); return; }
    const rows = items.map(it => {
      const scope = it.scope && it.scope.value ? `${esc(it.scope.kind)} ${esc(it.scope.value)}` : "<span data-safe-style='color:var(--text-muted)'>scope not recorded</span>";
      const range = (it.first && it.last) ? `${esc(String(it.first).slice(0, 10))} → ${esc(String(it.last).slice(0, 10))}` : "";
      const cats = (it.categories || []).map(c => {
        const ro = c.readOnly ? ` (read-only ${esc(c.readOnly.true)} / mutating ${esc(c.readOnly.false)} / unknown ${esc(c.readOnly.unknown)})` : "";
        return `<span class="cc-cat">${esc(c.name)} ${esc(c.count)}${ro}</span>`;
      }).join(", ");
      // A streamed upload's own account of itself (#2303): what was aggregated, capped or skipped.
      const disclosure = (it.importDisclosure || []).length
        ? `<div class="cc-import-disclosure" data-safe-style="margin-top:4px;font-size:11px;color:var(--text-muted)">${it.importDisclosure.map(d => `<div>${esc(d)}</div>`).join("")}</div>`
        : "";
      // A live collection is one row grown page by page (#2538): say how many pages it spans.
      const pages = it.pages ? `<div class="cc-pages" data-safe-style="font-size:11px;color:var(--text-muted)">across ${esc(it.pages)} collected page${it.pages === 1 ? "" : "s"}</div>` : "";
      // #3231: a read-permission check that could not run — never read as plain complete coverage.
      const unknown = (it.accessUnknown || []).length
        ? `<div class="cc-permission-unknown" data-safe-style="margin-top:4px;font-size:11px;color:var(--badge-warning-text)"><strong>permission unknown</strong> — ${it.accessUnknown.map(d => esc(d)).join(" ")}</div>`
        : "";
      return `<tr><td>${esc(CC_PROVIDER_LABEL[it.provider] || it.provider)}</td><td>${scope}</td><td>${esc(it.recordCount)}${pages}</td><td data-safe-style="color:var(--text-muted);font-size:11px">${range}</td><td>${cats}${unknown}${disclosure}</td></tr>`;
    }).join("");
    const caveatsHtml = caveats.length
      ? `<div class="cc-caveats" data-safe-style="margin-top:8px;font-size:11px;color:var(--text-muted)">${caveats.map(c => `<div>${esc(c)}</div>`).join("")}</div>`
      : "";
    el.innerHTML =
      `<div class="vql-result-wrap" tabindex="0" role="region" aria-label="Cloud coverage"><table class="vql-result"><thead><tr>` +
      `<th>Provider</th><th>Scope</th><th>Records</th><th>Range</th><th>Categories</th>` +
      `</tr></thead><tbody>${rows}</tbody></table></div>` + caveatsHtml + renderCloudWeaknesses();
  }

  // ── Playbook Match (#230) ──────────────────────────────────────────────────────────────────
  // Adversary Hints above answers "which techniques does this case share with a known group".
  // This answers the harder question: did they happen in the ORDER a published playbook describes.
  // Derived server-side (GET /cases/:id/playbook-match) from the bundled catalog of CISA-documented
  // ransomware chains — offline, no AI. Two rules this renderer exists to keep:
  //   - the caveat renders WITH the match, never as a tooltip. A named group beside a percentage
  //     reads as attribution unless it says plainly that it isn't.
  //   - every matched step is clickable through to the event that evidences it. A step marked
  //     green that the analyst can't verify is worse than no step at all.
  let playbookMatchData = null;
  let playbookMatchTimer = null;
  const playbookMatchLoad = panelLoader({
    key: "playbookMatch", err: "playbookMatchLoadErr", what: "the playbook match",
    ok: (d) => Array.isArray(d.observed) && Array.isArray(d.matches),
    apply: (d) => { playbookMatchData = d; renderPlaybookMatch(); },
    blank: () => { playbookMatchData = null; blankPanel("playbookMatch"); },
    reload: (caseId) => loadPlaybookMatch(caseId),
  });
  function loadPlaybookMatch(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("playbookMatch", caseId)) return; // #2854 hidden: load on reveal
    playbookMatchLoad.run(caseId, `/cases/${caseId}/playbook-match`);
  }
  function schedulePlaybookMatchReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(playbookMatchTimer);
    playbookMatchTimer = setTimeout(() => panelReload("playbookMatch", caseId, () => loadPlaybookMatch(caseId)), 800);
  }
  function renderPlaybookMatch() {
    const el = document.getElementById("playbookMatch");
    if (!el) return;
    const d = playbookMatchData;
    const caveat = `<div class="pm-caveat">⚠ ${esc((d && d.caveat) || "Sequence similarity to a published playbook — not attribution.")}</div>`;
    if (!d) {
      el.innerHTML = caveat + `<div class="pm-empty">Playbook catalog not available.</div>`;
      return;
    }
    const observed = d.observed || [];
    if (!observed.length) {
      el.innerHTML = caveat + `<div class="pm-empty">No ATT&amp;CK-tagged events in the timeline yet — sequence matching needs a chronology.</div>`;
      return;
    }
    const matches = d.matches || [];
    if (!matches.length) {
      el.innerHTML = caveat + `<div class="pm-empty">No published playbook matches this case's ${esc(observed.length)}-technique sequence at or above ${esc(d.minScore)}%.</div>`;
      return;
    }
    const meta = `<div class="pm-meta">Top ${esc(matches.length)} of the catalog · matched over ${esc(observed.length)} chronological technique${observed.length === 1 ? "" : "s"} · ${esc(d.source || "")}${d.generated ? ` (${esc(d.generated)})` : ""} · a step matches when it appears IN ORDER, allowing unrelated activity in between</div>`;
    const cards = matches.map(m => {
      const scope = m.scope === "host" && m.host
        ? `<span class="pm-scope" title="This chain holds together on one host's slice of the timeline">on ${esc(m.host)}</span>`
        : `<span class="pm-scope" title="This chain holds together across the whole case timeline, spanning hosts">case-wide</span>`;
      const ref = m.reference
        ? `<a class="pm-ref" href="${escAttr(m.reference)}" target="_blank" rel="noopener" title="The public advisory this chain was distilled from">source ↗</a>`
        : "";
      const steps = (m.steps || []).map((s, i) => {
        const cls = s.status === "matched" ? "pm-matched" : s.status === "out-of-order" ? "pm-ooo" : "pm-missing";
        const techUrl = attackUrl(s.step.technique);
        const tech = techUrl
          ? `<a class="pm-step-tech" href="${escAttr(techUrl)}" target="_blank" rel="noopener">${esc(s.step.technique)}</a>`
          : `<span class="pm-step-tech">${esc(s.step.technique)}</span>`;
        const tactic = s.tactic ? `<span class="pm-step-tactic">${esc(s.tactic)}</span>` : "";
        let status;
        if (s.status === "matched") {
          const base = s.matchKind === "base"
            ? ` <span class="pm-base" title="The case tagged a different sub-technique of the same base technique — a partial match">(base only: ${esc(s.matchedTechnique)})</span>`
            : "";
          const jump = s.matchedEventId
            ? ` <button type="button" class="pm-jump" data-act="playbookJumpToEvent" data-id="${escAttr(s.matchedEventId)}" title="Jump to the timeline event that evidences this step">evidence →</button>`
            : "";
          status = `<span class="pm-step-status">matched${base}</span>${jump}`;
        } else if (s.status === "out-of-order") {
          status = `<span class="pm-step-status" title="This technique IS in the case, but not at a point that keeps the chain — check host clocks and collection lag before reading anything into it">out of order</span>`;
        } else {
          status = `<span class="pm-step-status" title="Never observed — either it did not happen, or the evidence was not collected. See Evidence Gaps for what to collect.">not observed</span>`;
        }
        return `<div class="pm-step ${cls}"><span class="pm-step-n">${esc(i + 1)}</span>${tech}<span class="pm-step-name">${esc(s.step.name)}</span>${tactic}${status}</div>`;
      }).join("");
      const missing = (m.steps || []).filter(s => s.status === "missing");
      const gaps = missing.length
        ? `<div class="pm-gaps">${esc(missing.length)} step${missing.length === 1 ? "" : "s"} of this chain ${missing.length === 1 ? "was" : "were"} never evidenced — either they did not happen, or the evidence was not collected. <a class="pm-gaplink" data-act="playbookJumpToGaps">See Evidence Gaps for what to collect →</a></div>`
        : "";
      return `<div class="pm-card">` +
        `<div class="pm-card-head">` +
          `<span class="pm-name">${esc(m.name)}</span>${ref}${scope}` +
          `<span class="pm-score" title="Weighted fraction of the playbook's steps observed in order (exact sub-technique = full credit, base technique = half)">${esc(m.score)}% · ${esc(m.matchedCount)}/${esc((m.steps || []).length)} steps</span>` +
        `</div>` +
        `<div class="pm-desc">${esc(m.description)}</div>` +
        `<div class="pm-steps">${steps}</div>` +
        gaps +
      `</div>`;
    }).join("");
    el.innerHTML = caveat + meta + `<div class="pm-list">${cards}</div>`;
  }

  const mitigationsLoad = panelLoader({
    key: "attackMitigations", err: "mitigationsLoadErr", what: "the ATT&CK mitigations",
    ok: (d) => Array.isArray(d.byMitigation),
    apply: (d) => { mitigationsData = d; renderMitigations(); },
    blank: () => { mitigationsData = null; blankPanel("mitigationsPanel"); },
    reload: (caseId) => loadAttackMitigations(caseId),
  });
  function loadAttackMitigations(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("attackMitigations", caseId)) return; // #2854 hidden: load on reveal
    mitigationsLoad.run(caseId, `/cases/${caseId}/attack-mitigations`);
  }
  function scheduleAttackMitigationsReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(mitigationsTimer);
    mitigationsTimer = setTimeout(() => panelReload("attackMitigations", caseId, () => loadAttackMitigations(caseId)), 800);
  }

  // ── ATT&CK Mitigations (#178) — the concrete "what to do" layer above D3FEND ───────────────
  // For each identified technique, the MITRE ATT&CK mitigations (M-codes) recommended for it,
  // ranked by how many of the case's techniques each one addresses (highest-leverage first).
  // Each carries a concrete, technique-specific action. Offline; derived server-side.
  let mitigationsData = null;
  let mitigationsTimer = null;
  function renderMitigations() {
    const el = document.getElementById("mitigationsPanel");
    if (!el) return;
    const d = mitigationsData;
    // Stay quiet (let the D3FEND block below carry the empty/where-to-get-data messaging) unless
    // there are actual mitigations to show — this block is the "do this" highlight.
    if (!d || !d.mappedTechniqueCount || !d.caseTechniqueCount || !d.coveredTechniqueCount) { el.innerHTML = ""; return; }
    const head = `<div class="mit-h">Recommended mitigations — concrete ATT&CK actions, highest-leverage first</div>`;
    const meta = `<div class="mit-meta">${esc(d.byMitigation.length)} mitigation${d.byMitigation.length === 1 ? "" : "s"} covering ${esc(d.coveredTechniqueCount)} of ${esc(d.caseTechniqueCount)} identified technique${d.caseTechniqueCount === 1 ? "" : "s"} · MITRE ATT&CK v${esc(d.attackVersion)} · ordered by how many of this case's techniques each one addresses</div>`;
    const COV = 8;
    // One row per mitigation (mirrors the D3FEND row): the name carries the description on hover,
    // and the case technique(s) it applies to sit inline on the same line.
    const rows = (d.byMitigation || []).map(m => {
      const techs = m.techniques || [];
      const shown = techs.slice(0, COV).map(t => {
        const u = attackUrl(t);
        return u ? `<a href="${escAttr(u)}" target="_blank" rel="noopener" class="mit-tech">${esc(t)}</a>` : `<span class="mit-tech">${esc(t)}</span>`;
      }).join("");
      const moreN = techs.length - COV;
      const more = moreN > 0 ? `<span class="mit-more" title="${escAttr(techs.join(", "))}">+${esc(moreN)} more</span>` : "";
      const tip = m.description || "";
      const name = m.url
        ? `<a href="${escAttr(m.url)}" target="_blank" rel="noopener" class="mit-name" title="${escAttr(tip)}">${esc(m.id)} · ${esc(m.name)}</a>`
        : `<span class="mit-name" title="${escAttr(tip)}">${esc(m.id)} · ${esc(m.name)}</span>`;
      const applies = techs.length ? `<span class="mit-covers">applies to ${shown}${more}</span>` : "";
      return `<div class="mit-row">${name}${applies}</div>`;
    }).join("");
    el.innerHTML = head + meta + `<div class="mit-card">${rows}</div>`;
  }

  // AI remediation plan (#178): one text-only call → an incident-specific, prioritized action list,
  // grounded in the case's findings + the deterministic ATT&CK mitigations. Ephemeral (no save).
  function generateRemediation(btn) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    const msg = document.getElementById("remediationMsg");
    const out = document.getElementById("remediationPlan");
    btn.disabled = true;
    msg.textContent = "generating… (one AI call)";
    fetch(`/cases/${caseId}/remediation-plan`, { method: "POST" }).then(async r => {
      const j = await r.json().catch(() => ({}));
        if (globalThis.DfirCaseGone?.(caseId)) return;
      // A Presidio hold waits for the analyst — it is not a failure (#1782).
      if (!r.ok && typeof presidioHold === "function" && presidioHold(r.status, j)) {
        msg.textContent = presidioHoldText("Remediation plan");
        out.innerHTML = "";
        return;
      }
      if (!r.ok) {
        msg.textContent = j.error || (r.status === 501 ? "AI provider not configured — set one up in Settings → AI." : "Failed (restart the companion server if this endpoint 404s).");
        out.innerHTML = "";
        return;
      }
      msg.textContent = "";
      out.innerHTML = (j.plan && j.plan.trim())
        ? `<div class="rem-h">✨ Incident remediation plan <span class="rem-sub">AI-generated from this case — review before acting</span></div>` + mdToHtml(j.plan)
        : `<p data-safe-style="color:var(--text-muted)">No plan returned.</p>`;
    }).catch(e => { if (!globalThis.DfirCaseGone?.(caseId)) msg.textContent = "error: " + e.message; }).finally(() => { btn.disabled = false; });
  }

  window.loadBeacons = loadBeacons;
  window.scheduleBeaconsReload = scheduleBeaconsReload;
  window.loadEvidenceGaps = loadEvidenceGaps;
  window.scheduleEvidenceGapsReload = scheduleEvidenceGapsReload;
  window.loadCloudCoverage = loadCloudCoverage;
  window.scheduleCloudCoverageReload = scheduleCloudCoverageReload;
  window.loadPlaybookMatch = loadPlaybookMatch;
  window.schedulePlaybookMatchReload = schedulePlaybookMatchReload;
  window.loadAttackMitigations = loadAttackMitigations;
  // The ACTIONS dispatch table calls this one by name from a click.
  window.generateRemediation = generateRemediation;
  window.scheduleAttackMitigationsReload = scheduleAttackMitigationsReload;
})();
