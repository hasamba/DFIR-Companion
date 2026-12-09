// Super timeline (#188) — the paginated, faceted view over every event in the case (#415 tier 3).
// THE BIGGEST TIER-3 MOVE SO FAR, and the one where "owns its state" earns the wrapper most: sixteen
// mutable bindings — the pagination cursor, four facet lists with their selected sets, the two
// "ever seen" sets that make a NEW origin or host default to checked rather than filtered away, the
// promotion tick-list, and the saved timeframes. In a CLASSIC script every one of those is a page
// global that anything can write.
//
// TWO OF THEM USED TO BE WRITTEN FROM OUTSIDE and became setters rather than staying public:
// superOffset (reset by the pivot-to-timeline handler) -> resetSuperPagination(), and
// superSelectedLabels (replaced by the tag-pill click) -> setSuperLabelFilter(label). Nothing else.
//
// It calls back into the page for the row fragments (descHtml, eventDetailsBlock, tagPills,
// commentChip, explainChip, huntChip) and the bulk-tag modal — all from handlers or a render, never
// at load, so this file still loads cleanly on its own.
(function () {
  // Moved here from dashboard.html (#415): the page never used it; this module reads it in five places.
  const ST_PAGE = 100;

  let superOffset = 0;            // pagination cursor
  let superTotal = 0;
  let superOrigins = [];          // origin facet from the last query
  let superSelectedOrigins = null; // Set of CHECKED origins, or null = all checked
  let superKnownOrigins = new Set(); // origins ever seen — so a NEW origin (new import) defaults to checked
  let superHosts = [];            // host facet from the last query
  let superSelectedHosts = null;  // Set of CHECKED hosts, or null = all checked (exclude model, like origins)
  let superKnownHosts = new Set(); // hosts ever seen — a NEW host defaults to checked
  let superLabelsAvail = [];      // tag/label facet from the last query
  let superSelectedLabels = new Set(); // INCLUDE model: checked tags to filter to (empty = no tag filter = all)
  // Id maps for the three super-timeline filter dropdowns (origin/host exclude-model, tag include-model).
  const ST_DD = {
    origin: { wrap: "stOriginWrap", btn: "stOriginBtn", menu: "stOriginMenu", label: "⛏ Origins" },
    host:   { wrap: "stHostWrap",   btn: "stHostBtn",   menu: "stHostMenu",   label: "🖥 Hosts" },
    tag:    { wrap: "stTagWrap",    btn: "stTagBtn",    menu: "stTagMenu",     label: "🏷 Tags" },
  };
  let superPromote = new Set();   // event ids ticked for promotion — ALSO the general multi-select set
                                  // (bulk star/tag/promote all act on it), keyed by ("event", id) so it
                                  // unifies with the forensic timeline's tag/star machinery.
  let superTaggedOnly = false;    // filter: only events carrying ≥1 tag (server-side, tagged=1)
  let superStarredOnly = false;   // filter: only starred events (server-side, starred=1)
  // #2487: hide rows tagged dfir-collector (server-side excludeLabels) — off on every load, never remembered.
  let superHideCollector = false;
  // #2391: "Group repeats" — a VIEW only: consecutive identical rows on this page fold into the first,
  // with a ×N badge that shows each record. Remembered per browser; off by default.
  const ST_GROUP_KEY = "dfir.superGroupRepeats";
  const ST_GROUP_WINDOW_MS = 5 * 60_000;
  let superGroupRepeats = (() => { try { return localStorage.getItem(ST_GROUP_KEY) === "1"; } catch { return false; } })();
  let superSavedTimeframes = [];  // dwell-windows (saved timeframes)
  let superLoadRequestToken = 0;  // numbers every request; the newest one owns the status line
  let superPaintedToken = 0;      // #3450: the request whose answer is drawn — an older one never overwrites it
  const superCaseId = () => document.getElementById("caseId").value.trim();

  // Re-render the currently-loaded super-timeline page from cache so its inline tag pills / comment
  // counts / star state update after a tag/comment/star change — without a server round-trip. The
  // caller (loadTags/loadComments/toggleStar) has already refreshed tagsByTarget/commentsByTarget/
  // starredEvents, so the cached rows pick up the new state. No-op if the section was never loaded.
  function refreshSuperRows() {
    if (superRowsCase !== superFilterCase) return; // cached rows belong to the case being left (#2401)
    if (DfirState.lastSuperData() && document.getElementById("superTimelineList")) renderSuperTimeline(DfirState.lastSuperData(), superCaseId());
  }

  function superQueryString() {
    const stFromIso = utcInputToIso((document.getElementById("stFrom") || {}).value || "");
    const stToIso = utcInputToIso((document.getElementById("stTo") || {}).value || "");
    // Intersect with the main dashboard filter bar's time range (#8) — ISO UTC strings sort
    // lexically, so max()/min() picks the tighter bound on each side without a Date parse.
    const from = [stFromIso, DfirTimelineView.from()].filter(Boolean).sort().pop() || "";
    const to = [stToIso, DfirTimelineView.to()].filter(Boolean).sort()[0] || "";
    const p = new URLSearchParams();
    if (from) p.set("from", from);
    if (to) p.set("to", to);
    if (DfirTimelineView.search()) p.set("q", DfirTimelineView.search());
    if (DfirTimelineView.excludeTerms().length) p.set("excludeText", DfirTimelineView.excludeTerms().join(","));
    // Origins + hosts are EXCLUDE-model checklists: send the UNCHECKED items as the exclude list, so
    // all checked → exclude nothing → all shown; some unchecked → those hidden; ALL unchecked → 0
    // events. (An include list would treat "none checked" as "show all" — the bug this avoids.)
    //
    // The unchecked items come from every value SEEN in this case, not from the current facet: the
    // facet is window-scoped, so a narrow window returns an empty list, and the first query after
    // widening is built while the panel still holds that empty list (#1911). The server ignores a
    // name it does not hold, so excluding a value outside the window costs nothing.
    if (superSelectedOrigins) {
      const excluded = [...superKnownOrigins].filter(o => !superSelectedOrigins.has(o));
      if (excluded.length) p.set("exclude", excluded.join(","));
    }
    if (superSelectedHosts) {
      const excluded = [...superKnownHosts].filter(h => !superSelectedHosts.has(h));
      if (excluded.length) p.set("excludeHosts", excluded.join(","));
    }
    // Tags are an INCLUDE-model filter: checked tags narrow to events carrying at least one of them
    // (empty = no tag filter = all).
    if (superSelectedLabels.size) p.set("labels", [...superSelectedLabels].join(","));
    if (superTaggedOnly) p.set("tagged", "1");
    if (superStarredOnly) p.set("starred", "1");
    if (superHideCollector) p.set("excludeLabels", "dfir-collector");
    p.set("offset", String(superOffset));
    p.set("limit", String(ST_PAGE));
    return p.toString();
  }

  function loadSuperTimeline(caseId) {
    caseId = caseId || superCaseId();
    const list = document.getElementById("superTimelineList");
    const msg = document.getElementById("superTimelineMsg");
    if (!caseId) {
      if (msg) msg.textContent = "";
      if (list) list.innerHTML = "<div data-safe-style='color:var(--text-muted);font-size:12px'>Open a case to view its super-timeline.</div>";
      return;
    }
    scopeSuperFiltersToCase(caseId);
    // Taken here, not above: a call with no case sends nothing, so it must not invalidate a load
    // that is still in flight.
    const requestToken = ++superLoadRequestToken;
    // The question this request asks, kept so the answer can be checked against the question the
    // analyst is asking by the time it lands. See the re-query below.
    const askedFor = superQueryString();
    const askedVisit = superCaseGen; // #3450: an answer from an earlier visit to this case is never drawn
    if (msg) {
      msg.style.color = "var(--text-muted)";
      msg.textContent = "Loading super-timeline…";
    }
    // #3450: until this case's first answer is drawn, the list itself says it is loading — a "—"
    // there read as an empty case on a big one, where an answer takes seconds.
    if (list && superRowsCase !== caseId)
      list.innerHTML = "<div data-safe-style='color:var(--text-muted);font-size:12px'>Loading super-timeline…</div>";
    fetch(`/cases/${encodeURIComponent(caseId)}/super-timeline?${askedFor}`)
      .then(r => r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status)))
      .then(data => {
        // #3450: a newer request is on its way. The dashboard asks again on live updates, and on a big
        // case an answer takes longer than the updates come, so discarding every superseded answer
        // drew nothing at all. Draw this one when it answers the question still being asked (same
        // case, same filters) and nothing newer is drawn yet; the newest request keeps the status line.
        if (requestToken !== superLoadRequestToken) {
          const sameQuestion =
            superQueryString() === askedFor && superCaseGen === askedVisit && superFilterCase === caseId && superCaseId() === caseId;
          if (sameQuestion && requestToken > superPaintedToken) {
            superPaintedToken = requestToken;
            renderSuperTimeline(data, caseId);
          }
          return;
        }
        // The analyst moved the filters while this was in flight. This is the answer to a question
        // nobody is asking any more, so it is NOT drawn: painting it would put every event back on
        // screen under a filter that is set, which is the whole bug. Ask again instead, and leave
        // the loading line up until an answer to the current question arrives.
        //
        // This is why the panel needs no "a load is running" flag. Such a flag cannot be cleared
        // reliably: runPanelLoaders hands an ABORTED loader a promise that never settles, so one
        // cancelled case load would leave it stuck on and the panel re-querying a case the analyst
        // walked away from. An abandoned load simply never reaches this line.
        if (superQueryString() !== askedFor) { loadSuperTimeline(caseId); return; }
        if (msg) msg.textContent = "";
        superPaintedToken = requestToken;
        renderSuperTimeline(data, caseId);
      })
      .catch(e => {
        if (requestToken !== superLoadRequestToken) return;
        if (msg) {
          msg.style.color = "var(--badge-danger-text)";
          msg.textContent = "failed to load super-timeline: " + e.message + " — restart the companion server if this 404s";
        }
        if (list && superRowsCase !== caseId) list.innerHTML = ""; // the loading line goes; the error says why
      });
  }

  // The origin/host choices belong to ONE case. They used to be pruned against every answer, which
  // hid that; kept across a narrow window (#1911) they would otherwise follow the analyst into the
  // next case and hide a host there that happens to share a name. Reset before the first query.
  // So does the rest (#2401): carried over, the selection sent A's ids to B and the page/filters/time
  // range made B look empty. A's rows are disowned (superRowsCase) so Select-all cannot tick them;
  // superCaseGen numbers each visit (A -> B -> A). Group repeats is a browser preference and stays.
  let superFilterCase = null;
  let superCaseGen = 0, superRowsCase = null; // visit number; the case whose rows were last drawn
  const stAiFree = () => [["stStarredReport", "✨ Starred report"], ["stViewSummary", "✨ Summarize view"]].forEach(([id, t]) => { const b = document.getElementById(id); if (b) { b.disabled = false; b.textContent = t; } }); // #2933: a new visit frees both
  function scopeSuperFiltersToCase(caseId) {
    if (caseId === superFilterCase) return;
    superFilterCase = caseId; superCaseGen++; stAiFree();
    superSelectedOrigins = null; superKnownOrigins = new Set();
    superSelectedHosts = null;
    superKnownHosts = new Set();
    superPromote = new Set(); superSelectedLabels = new Set();
    superOffset = 0; superTaggedOnly = false; superStarredOnly = false; superHideCollector = false; paintSuperToggles();
    ["stFrom", "stTo", "stTimeframe"].forEach((id) => { const el = document.getElementById(id); if (el) el.value = ""; });
    const list = document.getElementById("superTimelineList"); if (list && superRowsCase !== null) list.innerHTML = "";
  }
  function paintSuperToggles() {
    const t = document.getElementById("stTaggedOnly"), s = document.getElementById("stStarredOnly");
    if (t) { t.textContent = superTaggedOnly ? "☑ Tagged only" : "☐ Tagged only"; t.classList.toggle("active", superTaggedOnly); }
    if (s) { s.textContent = superStarredOnly ? "★ Starred only" : "☆ Starred only"; s.classList.toggle("active", superStarredOnly); }
    const h = document.getElementById("stHideCollector"); if (h) { h.textContent = superHideCollector ? "☑ Hide collector calls" : "☐ Hide collector calls"; h.classList.toggle("active", superHideCollector); }
  }

  function renderSuperFilters(data) {
    superOrigins = Array.isArray(data.origins) ? data.origins : [];
    superHosts = Array.isArray(data.hosts) ? data.hosts : [];
    superLabelsAvail = Array.isArray(data.labelsAvailable) ? data.labelsAvailable : [];
    // Origins + hosts are EXCLUDE-model: seed the checked set to "all" on first sight, and a NEW facet
    // (a fresh import) defaults to CHECKED so exclude-filtering never silently hides fresh data; a box
    // the analyst actually unchecked stays unchecked.
    //
    // NO PRUNING against the current facet (#1911). The facet is window-scoped: a To time before
    // every event returns an empty list, and pruning against it unticked every box while the "ever
    // seen" sets kept the names — so after Clear time they came back as known and stayed unticked.
    // A choice for a value outside the window is kept until the value comes back. Nothing reads a
    // stale entry by mistake: the dropdown counts only the current facet, and the exclude list is
    // "seen minus checked", so a kept tick excludes nothing.
    if (superSelectedOrigins === null) superSelectedOrigins = new Set(superOrigins);
    for (const o of superOrigins) if (!superKnownOrigins.has(o)) { superKnownOrigins.add(o); superSelectedOrigins.add(o); }
    if (superSelectedHosts === null) superSelectedHosts = new Set(superHosts);
    for (const h of superHosts) if (!superKnownHosts.has(h)) { superKnownHosts.add(h); superSelectedHosts.add(h); }
    // Tags are INCLUDE-model: prune selected tags that vanished so a stale filter can't hide everything.
    for (const l of [...superSelectedLabels]) if (!superLabelsAvail.includes(l)) superSelectedLabels.delete(l);
    renderStDropdown("origin", superOrigins, superSelectedOrigins, false);
    renderStDropdown("host", superHosts, superSelectedHosts, false);
    renderStDropdown("tag", superLabelsAvail, superSelectedLabels, true);
  }

  // Build one super-timeline filter dropdown (mirrors the forensic ⛏ Sources menu). `include` picks the
  // model: exclude-model (origins/hosts) shows "(shown/total)" and defaults all-checked; include-model
  // (tags) shows "(N)" selected and defaults none. Hidden when the facet is empty (nothing to filter).
  function renderStDropdown(kind, facet, selectedSet, include) {
    const ids = ST_DD[kind];
    const wrap = document.getElementById(ids.wrap), btn = document.getElementById(ids.btn), menu = document.getElementById(ids.menu);
    if (!wrap || !btn || !menu) return;
    if (!facet.length) { wrap.style.display = "none"; menu.hidden = true; return; }
    wrap.style.display = "";
    if (include) {
      const n = selectedSet.size;
      btn.classList.toggle("active", n > 0);
      btn.textContent = n > 0 ? `${ids.label} (${n})` : ids.label;
    } else {
      const shown = facet.filter(f => selectedSet.has(f)).length;
      btn.classList.toggle("active", shown < facet.length);
      btn.textContent = shown < facet.length ? `${ids.label} (${shown}/${facet.length})` : ids.label;
    }
    const actions = include
      ? `<button type="button" class="src-menu-link" data-stnone="${kind}">Clear</button>`
      : `<button type="button" class="src-menu-link" data-stall="${kind}">All</button><button type="button" class="src-menu-link" data-stnone="${kind}">None</button>`;
    menu.innerHTML = `<div class="src-menu-actions">${actions}</div>` +
      facet.map(f => `<label class="src-item"><input type="checkbox" class="st-dd-cb" data-kind="${kind}" value="${escAttr(f)}"${selectedSet.has(f) ? " checked" : ""}><span>${esc(f)}</span></label>`).join("");
  }

  function stFacet(kind) { return kind === "origin" ? superOrigins : kind === "host" ? superHosts : superLabelsAvail; }
  function stSelectedSet(kind) { return kind === "origin" ? superSelectedOrigins : kind === "host" ? superSelectedHosts : superSelectedLabels; }
  function stToggleFacet(kind, val, checked) {
    const set = stSelectedSet(kind);
    if (!set) return;
    if (checked) set.add(val); else set.delete(val);
    superPage(0);
  }
  function stSetAllFacet(kind, checked) {
    const facet = stFacet(kind), set = stSelectedSet(kind);
    if (!set) return;
    // All ticks every value seen in this case, not only the ones this window shows: the exclude list
    // is "seen minus checked", so a value left unticked outside the window would stay hidden after
    // the analyst pressed All (#1911). Tags (include-model) have no "seen" set and use the facet.
    const known = kind === "origin" ? superKnownOrigins : kind === "host" ? superKnownHosts : null;
    if (checked) (known ? [...known, ...facet] : facet).forEach(f => set.add(f)); else set.clear();
    superPage(0);
  }
  function stCloseDropdowns() { document.querySelectorAll(".st-dd .src-filter-menu").forEach(m => { m.hidden = true; }); }

  function renderSuperTimeline(data, caseId) {
    superRowsCase = caseId || superFilterCase;
    DfirState.setLastSuperData(data);   // cache for client-side re-render on tag/comment/star change
    superTotal = Number(data.total) || 0;
    // A broad text search stops counting past 10,000 matches (#2069): the total is then a floor,
    // shown as "10,000+" like the forensic timeline's search, and the last page is unknown.
    const isFloor = !!data.totalIsLowerBound;
    const totalText = isFloor ? `${superTotal.toLocaleString("en-US")}+` : String(superTotal);
    const badge = document.getElementById("superTimelineBadge");
    if (badge) {
      // Match the forensic timeline badge format: "(N events — page X of Y)".
      const pages = superTotal ? Math.ceil(superTotal / ST_PAGE) : 0;
      const page = superTotal ? Math.floor(superOffset / ST_PAGE) + 1 : 0;
      const pageText = isFloor ? `page ${page}` : `page ${page} of ${pages}`;
      badge.textContent = superTotal ? ` (${totalText} events — ${pageText})` : "";
      badge.title = isFloor ? `More than ${totalText.slice(0, -1)} events match — narrow the term for an exact count` : "";
    }
    renderSuperFilters(data);
    const pager = document.getElementById("stPager");
    const events = Array.isArray(data.events) ? data.events : [];
    const shownFrom = superTotal ? superOffset + 1 : 0;
    const shownTo = superOffset + events.length;
    if (pager) pager.textContent = superTotal ? `${shownFrom}–${shownTo} of ${totalText}` : "0 events";
    const prev = document.getElementById("stPrev"), next = document.getElementById("stNext");
    if (prev) prev.disabled = superOffset <= 0;
    // Under a floor the last page is unknown: a full page means there may be more.
    if (next) next.disabled = isFloor ? events.length < ST_PAGE : superOffset + ST_PAGE >= superTotal;
    const el = document.getElementById("superTimelineList");
    if (!el) return;
    // Starred-only is now a SERVER-side filter (starred=1) — the rows here are already filtered.
    const rows = events;
    if (!rows.length) {
      el.innerHTML = superStarredOnly
        ? "<div data-safe-style='color:var(--text-muted);font-size:12px'>No starred events match the current filters — star rows (☆) to build the review set.</div>"
        : "<div data-safe-style='color:var(--text-muted);font-size:12px'>No events yet — import evidence (or run the Super-Timeline Triage bundle) and they'll appear here.</div>";
      updateSuperSelBar(rows);
      return;
    }
    const rowHtml = (e, groupBadge) => {
      const origin = e.artifactName || (Array.isArray(e.sources) && e.sources[0]) || "Unknown";
      const sev = e.severity || "Info";
      const starred = DfirStarred.has(e.id);
      // Affected host as a leading chip (like the forensic timeline), with the redundant trailing
      // "@ <host>" many importers append stripped off the description.
      let desc = String(e.description || "");
      if (e.asset) desc = stripHostSuffix(desc, e.asset);
      // The origin is already its own column (below) — several importers also repeat it inside the
      // description, showing it twice per row. Three known shapes: a leading "<origin>: " / "<origin> "
      // prefix (Volatility/Rekall, Falcon Sandbox…); "<origin>/<subcategory>: …" (Chainsaw's own
      // "Chainsaw/Sigma: …" / "Chainsaw/Service Installation: …" format); or a bracketed
      // "<tool> [<origin>] …" prefix (the Velociraptor/DetectRaptor importer's "Velociraptor
      // [artifact] detection: …" format).
      if (origin && origin !== "Unknown") {
        const escOrigin = origin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        desc = desc.replace(new RegExp("^\\s*" + escOrigin + "(?:/[^:]+)?\\s*[:\\-]?\\s+", "i"), "");
        desc = desc.replace(new RegExp("^\\s*(?:\\S+\\s+)?\\[" + escOrigin + "\\]\\s*[:\\-]?\\s*", "i"), "");
      }
      const host = e.asset ? `<span class="ev-host" title="Affected host / asset">${ICON_HOST} ${esc(e.asset)}</span> ` : "";
      // Persistent state so the promote button gives lasting feedback instead of a fire-and-forget
      // "promoting…" toast: once an event's id lands in the forensic timeline, every subsequent load
      // of the super-timeline marks it, even after paging away or reloading the page.
      const promotedBadge = e.promoted
        ? `<span class="ev-promoted-badge" title="Already pulled into the forensic timeline — promoting again is safe but a no-op">✓ Promoted</span> `
        : "";
      // Per-row controls unified with the forensic timeline: star, comment, tag (all keyed by
      // ("event", e.id)). The delegated click handler on <main> already routes these for super rows.
      // Context button: scope From/To to this event's timestamp ± a window. Data-attr carries the ISO ts.
      const ctx = e.timestamp
        ? `<button class="st-ctx" data-ts="${escAttr(e.timestamp)}" title="Scope the timeline to a window around this event">${ICON_TARGET}</button>`
        : "";
      // #8 Velociraptor deep-link: a small "→ Velociraptor" link back to the originating hunt/flow.
      const veloLink = e.veloUrl
        ? ` <a href="${escAttr(e.veloUrl)}" target="_blank" rel="noopener" class="ev-jump" title="Open this hunt/flow in the Velociraptor GUI">${ICON_EXTERNAL} Velociraptor</a>`
        : "";
      // Everything beyond the compact title collapses into one shared [details] panel (#1/#2/#3) —
      // same helper the forensic timeline uses, so ST no longer only shows details for the rare event
      // whose raw `message` differs from its description; MITRE/findings/evidence/decoded payloads
      // (fields ST didn't previously surface at all) now show up here too.
      const details = eventDetailsBlock(e, e.id, desc, caseId);
      // Same .ev-row/.ev-col-ctrl/.ev-col-time/.ev-col-content structure as the forensic timeline
      // (renderTimelineEvents) instead of a bespoke inline-styled flex row — ST and FT now look and
      // behave like the same component, just fed from different sources.
      return `<div class="ev-row" data-evid="${escAttr(e.id)}">` +
        `<div class="ev-col-ctrl">` +
        `<input type="checkbox" class="st-row-cb" data-evid="${escAttr(e.id)}" ${superPromote.has(e.id) ? "checked" : ""} title="Select (for promotion / bulk star / bulk tag)" data-act="toggleSuperPromote" data-act-on="change" data-id="${escAttr(e.id)}" />` +
        `<button class="ev-star${starred ? " starred" : ""}" data-evid="${escAttr(e.id)}" title="${starred ? "Unstar event" : "Star event"}">${ICON_STAR}</button>` +
        `${commentChip("event", e.id)} ${tagAddBtn("event", e.id)} ${huntChip("event", e.id)} ${explainChip(e.id)} ${ctx}` +
        `</div>` +
        `<div class="ev-col-time"><span class="sev-${escAttr(sev)}">${esc(e.timestamp || "")}</span></div>` +
        `<div class="ev-col-content">` +
        `<span class="ev-origin" title="origin">${esc(origin)}</span> ${groupBadge || ""}${promotedBadge}` +
        `${superTagPills("event", e.id)}${host}${details.toggle} ${sigmaHinted(e, descHtml(details.title))}${veloLink}` +
        `${details.panel}` +
        `</div>` +
        `</div>`;
    };
    el.innerHTML = superGroupRepeats ? superGroupedHtml(rows, rowHtml, ST_GROUP_WINDOW_MS) : rows.map((e) => rowHtml(e)).join("");
    updateSuperSelBar(rows);
  }

  function toggleSuperGroupRepeats() {
    superGroupRepeats = !superGroupRepeats;
    try { localStorage.setItem(ST_GROUP_KEY, superGroupRepeats ? "1" : "0"); } catch { /* the choice lasts for this page */ }
    syncSuperGroupButton();
    refreshSuperRows();
  }

  function syncSuperGroupButton() {
    const b = document.getElementById("stGroupRepeats");
    if (!b) return;
    b.textContent = superGroupRepeats ? "☑ Group repeats" : "☐ Group repeats";
    b.classList.toggle("active", superGroupRepeats);
  }

  // A super row's tag pills, each a one-click tag filter — js/dashboard-tags.js filterTagPills().
  const superTagPills = (type, id) => (typeof filterTagPills === "function" ? filterTagPills(type, id) : "");

  // Reflect the current multi-selection (superPromote) onto the select-all checkbox + count, scoped to
  // the rows currently shown on this page.
  function updateSuperSelBar(rows) {
    const ids = rows.map(e => e.id);
    const sa = document.getElementById("stSelectAll");
    if (sa) {
      const allSel = ids.length > 0 && ids.every(id => superPromote.has(id));
      const someSel = ids.some(id => superPromote.has(id));
      sa.checked = allSel;
      sa.indeterminate = someSel && !allSel;
    }
    const cnt = document.getElementById("stSelCount");
    if (cnt) cnt.textContent = superPromote.size ? `${superPromote.size} selected` : "";
  }

  // Super-timeline filter dropdowns: open/close on the button, All/None/Clear links, and outside-click
  // to close. Checkbox changes are handled by the 'change' listener below. (Mirrors the forensic ⛏
  // Sources menu, but for three menus keyed by data-kind.)
  // DEFERRED TO AN INITIALIZER. These are delegated listeners on DOCUMENT, so they would in fact
  // attach fine at load — but this file is a <head> script and every other feature module here
  // defers its wiring, so a reader cannot tell 'safe at load' from 'forgot to defer' without
  // checking each one. The page calls initSuperTimeline() where the block used to sit.
  function initSuperTimeline() {
    syncSuperGroupButton();
    document.addEventListener("click", (e) => {
      const openBtn = e.target.closest && e.target.closest(".st-dd .src-filter-btn");
      if (openBtn) {
        const menu = openBtn.parentElement.querySelector(".src-filter-menu");
        const willOpen = menu && menu.hidden;
        stCloseDropdowns();
        if (menu) menu.hidden = !willOpen;
        return;
      }
      const allLink = e.target.closest && e.target.closest("[data-stall]");
      if (allLink) { stSetAllFacet(allLink.getAttribute("data-stall"), true); return; }
      const noneLink = e.target.closest && e.target.closest("[data-stnone]");
      if (noneLink) { stSetAllFacet(noneLink.getAttribute("data-stnone"), false); return; }
      // A click anywhere outside the dropdowns (and not on a checkbox inside a menu) closes them.
      if (!(e.target.closest && e.target.closest(".st-dd"))) stCloseDropdowns();
    });
    document.addEventListener("change", (e) => {
      const cb = e.target.closest && e.target.closest(".st-dd-cb");
      if (!cb) return;
      stToggleFacet(cb.getAttribute("data-kind"), cb.value, cb.checked);
    });
  }

  function toggleSuperPromote(id, checked) {
    if (checked) superPromote.add(id); else superPromote.delete(id);
    if (DfirState.lastSuperData()) updateSuperSelBar(currentSuperRows());
  }

  // The rows currently on screen (starred-only is server-side now, so this is just the page).
  function currentSuperRows() {
    if (superRowsCase !== superFilterCase) return []; // the case being left — not this case's rows
    return (DfirState.lastSuperData() && Array.isArray(DfirState.lastSuperData().events)) ? DfirState.lastSuperData().events : [];
  }

  // Select-all: tick/untick every row currently shown on this page.
  function toggleSuperSelectAll(checked) {
    const rows = currentSuperRows();
    rows.forEach(e => { if (checked) superPromote.add(e.id); else superPromote.delete(e.id); });
    refreshSuperRows();
  }

  // Bulk star: star all selected if any is unstarred, else unstar all (shared serialized helper).
  function superBulkStar() {
    const caseId = superCaseId();
    const ids = [...superPromote];
    const m = document.getElementById("superTimelineMsg");
    if (!caseId || !ids.length) { if (m) { m.style.color = "var(--text-muted)"; m.textContent = "tick some events first"; } return; }
    bulkStarIds(caseId, ids, m);
  }

  // Bulk tag: reuse the forensic bulk-tag modal (it applies a tag to every id in the list, keyed by
  // ("event", id)) against the super selection set.
  function superBulkTag() {
    const ids = [...superPromote];
    if (!ids.length) { const m = document.getElementById("superTimelineMsg"); if (m) { m.style.color = "var(--text-muted)"; m.textContent = "tick some events first"; } return; }
    openBulkTagModal(ids, "event");
  }

  // Toggle "Tagged only" (server-side tagged=1) and reload from the first page.
  function toggleSuperTaggedOnly() {
    superTaggedOnly = !superTaggedOnly;
    paintSuperToggles();
    superPage(0);
  }

  function toggleSuperHideCollector() { superHideCollector = !superHideCollector; paintSuperToggles(); superPage(0); } // #2487

  // Toggle "Starred only" (server-side starred=1 — filters the WHOLE super-timeline) and reload.
  function toggleSuperStarredOnly() {
    superStarredOnly = !superStarredOnly;
    paintSuperToggles();
    superPage(0);
  }

  // --- Starred report + view summary (TimeSketch-style; button-triggered ONLY, never automatic) --
  let lastStarredReport = null;   // last generated (unsaved) report — what "Save to case" persists

  function stRenderNote(text, isError) {
    const panel = document.getElementById("stAiPanel");
    if (!panel) return;
    panel.hidden = false;
    panel.innerHTML = `<div data-safe-style="font-size:12px;color:${isError ? "var(--sev-high)" : "var(--text-muted)"}">${esc(text)}</div>`;
  }

  // Render an AI markdown result with Copy (+ Save to case when onSave is provided).
  function stRenderAiPanel(title, markdown, meta, onSave) {
    const panel = document.getElementById("stAiPanel");
    if (!panel) return;
    panel.hidden = false;
    panel.innerHTML = `<div class="info-card" data-safe-style="border-left:3px solid var(--accent)">`
      + `<div data-safe-style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px">`
      + `<strong data-safe-style="font-size:12px">${esc(title)}</strong>`
      + `<span data-safe-style="font-size:11px;color:var(--text-muted)">${esc(meta || "")}</span>`
      + `<span data-safe-style="flex:1"></span>`
      + `<button id="stAiCopy" class="ev-bulk-btn" title="Copy the raw markdown">Copy</button>`
      + (onSave ? `<button id="stAiSave" class="ev-bulk-btn" title="Save to the case (survives reload; overwrites the previous saved report)">Save to case</button>` : "")
      + `<button id="stAiClose" class="ev-bulk-btn" title="Close">✕</button>`
      + `<span id="stAiMsg" data-safe-style="font-size:11px;color:var(--text-muted)"></span></div>`
      + `<div>${mdToHtml(markdown)}</div></div>`;
    document.getElementById("stAiCopy").onclick = () => {
      navigator.clipboard.writeText(markdown).then(
        () => { const m = document.getElementById("stAiMsg"); if (m) m.textContent = "copied ✓"; },
        () => { const m = document.getElementById("stAiMsg"); if (m) m.textContent = "copy failed"; });
    };
    document.getElementById("stAiClose").onclick = () => { panel.hidden = true; panel.innerHTML = ""; };
    const save = document.getElementById("stAiSave");
    if (save) save.onclick = onSave;
  }

  // #2937: is this visit (superCaseGen) still the one an action was sent in, for the case on screen?
  const stLive = (caseId, gen = superCaseGen) => () => gen === superCaseGen && caseId === superCaseId();
  function saveStarredReport() {
    const caseId = superCaseId(), live = stLive(caseId);
    if (!caseId || !lastStarredReport || lastStarredReport.caseId !== caseId) return;
    const say = (t) => { const m = document.getElementById("stAiMsg"); if (m && live()) m.textContent = t; };
    fetch(`/cases/${caseId}/starred-report`, { method: "PUT", headers: { "content-type": "application/json" },
      body: JSON.stringify({ markdown: lastStarredReport.markdown, eventCount: lastStarredReport.eventCount }) })
      .then(r => { if (!r.ok) throw new Error("HTTP " + r.status); say("saved to case ✓"); })
      .catch(e => say("save failed: " + e.message));
  }

  // On case load: a previously-saved report reappears in the panel (read-only; no Save button).
  function loadSavedStarredReport(caseId) {
    const panel = document.getElementById("stAiPanel");
    if (panel) { panel.hidden = true; panel.innerHTML = ""; }   // clear the previous case's panel
    lastStarredReport = null;
    fetch(`/cases/${caseId}/starred-report`)
      .then(r => r.ok ? r.json() : null)
      .then(d => {
        if (!d || !d.markdown) return;
        const when = d.savedAt ? new Date(d.savedAt).toLocaleString() : "";
        stRenderAiPanel("✨ Starred events report", d.markdown, `saved${when ? " " + when : ""}${d.eventCount ? ` — ${d.eventCount} starred events` : ""}`, null);
      })
      .catch(() => {});
  }

  function genStarredReport() {
    const caseId = superCaseId(), gen = superCaseGen; // #2933: the visit the request was sent in
    if (!caseId) return;
    if (!DfirStarred.count()) {
      stRenderNote("No starred events yet — star rows (☆) in the timeline first; the report runs over only the starred set.");
      return;
    }
    const btn = document.getElementById("stStarredReport");
    btn.disabled = true; btn.textContent = "✨ generating…";
    fetch(`/cases/${caseId}/starred-report`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })
      .then(async r => {
        const d = await r.json().catch(() => ({}));
        // A Presidio hold waits for the analyst — it is not a failure (#1782).
        if (!r.ok && typeof presidioHold === "function" && presidioHold(r.status, d)) throw Object.assign(new Error("presidio hold"), { presidioHold: true });
        if (!r.ok) throw Object.assign(new Error(d.error || ("HTTP " + r.status)), { status: r.status });
        return d;
      })
      .then(d => {
        if (gen !== superCaseGen || caseId !== superCaseId()) return; // switched, or cancelled and reopened
        lastStarredReport = { ...d, caseId };
        stRenderAiPanel("✨ Starred events report", d.markdown || "(empty report)",
          d.truncated ? `${d.usedEvents} of ${d.eventCount} starred events (AI input budget)` : `${d.eventCount} starred event${d.eventCount !== 1 ? "s" : ""}`,
          saveStarredReport);
      })
      .catch(e => gen !== superCaseGen || caseId !== superCaseId() ? null : e.presidioHold ? stRenderNote(presidioHoldText("Starred report"))
        : stRenderNote(e.status === 501 ? "AI provider not configured (Settings → AI)." : "starred report failed: " + e.message, true))
      .finally(() => { if (gen === superCaseGen) { btn.disabled = false; btn.textContent = "✨ Starred report"; } });
  }

  function genViewSummary() {
    const caseId = superCaseId(), gen = superCaseGen;
    if (!caseId) return;
    if (DfirState.lastSuperData() && !superTotal) { stRenderNote("Nothing to summarize — the current filters match no events."); return; }
    const btn = document.getElementById("stViewSummary");
    btn.disabled = true; btn.textContent = "✨ summarizing…";
    // Exactly the filter set the timeline query uses, minus pagination (the summary covers the
    // WHOLE match, not the visible page).
    const p = new URLSearchParams(superQueryString());
    p.delete("offset"); p.delete("limit");
    const body = Object.fromEntries(p.entries());
    fetch(`/cases/${caseId}/view-summary`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })
      .then(async r => {
        const d = await r.json().catch(() => ({}));
        // A Presidio hold waits for the analyst — it is not a failure (#1782).
        if (!r.ok && typeof presidioHold === "function" && presidioHold(r.status, d)) throw Object.assign(new Error("presidio hold"), { presidioHold: true });
        if (!r.ok) throw Object.assign(new Error(d.error || ("HTTP " + r.status)), { status: r.status });
        return d;
      })
      .then(d => {
        if (gen !== superCaseGen || caseId !== superCaseId()) return; // switched, or cancelled and reopened
        stRenderAiPanel("✨ View summary", d.markdown || "(empty summary)",
          d.truncated ? `${d.usedEvents} of ${d.eventCount} matching events summarized` : `${d.eventCount} matching event${d.eventCount !== 1 ? "s" : ""}`,
          null);
      })
      .catch(e => gen !== superCaseGen || caseId !== superCaseId() ? null : e.presidioHold ? stRenderNote(presidioHoldText("View summary"))
        : stRenderNote(e.status === 501 ? "AI provider not configured (Settings → AI)." : "view summary failed: " + e.message, true))
      .finally(() => { if (gen === superCaseGen) { btn.disabled = false; btn.textContent = "✨ Summarize view"; } });
  }

  // Inline ±window menu anchored to a ⌖ button. Only one is open at a time.
  function closeSuperCtxMenu() {
    const m = document.getElementById("stCtxMenu");
    if (m) { if (m.__outside) document.removeEventListener("mousedown", m.__outside); m.remove(); }
  }
  // ⌖ context menu: a floating popover anchored under the ⌖ button. It's position:fixed on <body>
  // (NOT inline in the row) so its ±window chips never crowd the adjacent timestamp column.
  function openSuperCtxMenu(btn) {
    const existing = document.getElementById("stCtxMenu");
    // Second click on the same ⌖ toggles the menu closed.
    if (existing && existing.__anchor === btn) { closeSuperCtxMenu(); return; }
    closeSuperCtxMenu();
    const ts = btn.getAttribute("data-ts") || "";
    const wins = [["±1s", 1000], ["±5s", 5000], ["±10s", 10000], ["±1m", 60000], ["±5m", 300000], ["±10m", 600000], ["±1h", 3600000]];
    const menu = document.createElement("div");
    menu.id = "stCtxMenu";
    menu.__anchor = btn;
    menu.style.cssText = "position:fixed;z-index:9999;display:flex;flex-wrap:wrap;gap:4px;max-width:230px;"
      + "background:var(--bg-secondary);border:1px solid var(--border-strong);border-radius:6px;padding:6px;box-shadow:0 4px 14px rgba(0,0,0,.5)";
    menu.innerHTML = `<div data-safe-style="width:100%;font-size:10px;color:var(--text-faint);margin-bottom:1px">Scope timeline to a window around this event</div>`
      + wins.map(([label, ms]) =>
        `<button class="st-ctx-win" data-ts="${escAttr(ts)}" data-ms="${ms}" title="Scope From/To to this event ${esc(label)}">${esc(label)}</button>`).join("");
    // Chip clicks handled here (the menu lives outside <main>, so the delegated handler won't see it).
    menu.addEventListener("click", (ev) => {
      const w = ev.target.closest && ev.target.closest(".st-ctx-win");
      if (!w) return;
      superScopeToWindow(w.getAttribute("data-ts"), Number(w.getAttribute("data-ms")));
      closeSuperCtxMenu();
    });
    document.body.appendChild(menu);
    // Anchor below the ⌖, clamped into the viewport (flip above if it would overflow the bottom).
    const z = window.pageZoom ? window.pageZoom() : 1; // text-size zoom (js/dashboard-theme.js)
    const r = btn.getBoundingClientRect(), mw = menu.offsetWidth * z, mh = menu.offsetHeight * z;
    let left = r.left, top = r.bottom + 4;
    if (left + mw > window.innerWidth - 8) left = window.innerWidth - mw - 8;
    if (top + mh > window.innerHeight - 8) top = r.top - mh - 4;
    menu.style.left = Math.max(8, left) / z + "px";
    menu.style.top = Math.max(8, top) / z + "px";
    // Click anywhere outside the menu (or the ⌖ itself) closes it.
    menu.__outside = (ev) => {
      if (menu.contains(ev.target) || (ev.target.closest && ev.target.closest(".st-ctx"))) return;
      closeSuperCtxMenu();
    };
    setTimeout(() => document.addEventListener("mousedown", menu.__outside), 0);
  }

  // ⌖ context: set From/To to an event's timestamp ± a window (ms) and reload.
  function superScopeToWindow(iso, windowMs) {
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return;
    const from = new Date(t - windowMs).toISOString();
    const to = new Date(t + windowMs).toISOString();
    const f = document.getElementById("stFrom"), tt = document.getElementById("stTo"), tf = document.getElementById("stTimeframe");
    if (f) f.value = isoToUtcInput(from);
    if (tt) tt.value = isoToUtcInput(to);
    if (tf) tf.value = "";
    superPage(0);
  }

  // #2217: the Sigma coverage card's per-row pivot. The origin filter is an EXCLUDE model, so the
  // caller passes every origin of the case: a panel never loaded for this case knows none, and with
  // nothing to exclude it would show every row. The super-timeline is hidden in some built-in
  // views, so it is revealed first.
  function filterSuperTimelineToOrigin(origin, allOrigins) {
    const caseId = superCaseId();
    if (!caseId || !origin) return;
    scopeSuperFiltersToCase(caseId);
    const all = Array.isArray(allOrigins) ? allOrigins.filter((o) => typeof o === "string") : [];
    superKnownOrigins = new Set([...superKnownOrigins, ...all, origin]);
    superSelectedOrigins = new Set([origin]);
    superOffset = 0;
    if (typeof revealSection === "function") revealSection("sec-super-timeline");
    loadSuperTimeline(caseId);
  }

  function superPage(delta) {
    const next = superOffset + delta * ST_PAGE;
    // delta 0 = re-query current page after a filter change (reset to first page).
    superOffset = delta === 0 ? 0 : Math.max(0, next);
    loadSuperTimeline();
  }

  // ONE PROMOTE PER VISIT (#2401): no double send. An answer for an earlier visit neither clears the
  // new selection nor reloads the panel with the old case id.
  let superPromoteInFlight = null; // the visit (superCaseGen) whose promote is in flight, or null
  function promoteSuperSelected() {
    const caseId = superCaseId();
    const msg = document.getElementById("superTimelineMsg");
    if (!caseId) { if (msg) msg.textContent = "open a case first"; return; }
    const gen = superCaseGen;
    if (superPromoteInFlight === gen) { if (msg) { msg.style.color = "var(--text-muted)"; msg.textContent = "promoting… (already sent)"; } return; }
    const eventIds = [...superPromote];
    if (!eventIds.length) { if (msg) { msg.textContent = "tick some events first"; } return; }
    const stillHere = () => gen === superCaseGen && superCaseId() === caseId; superPromoteInFlight = gen;
    if (msg) { msg.style.color = "var(--text-muted)"; msg.textContent = "promoting…"; }
    fetch(`/cases/${encodeURIComponent(caseId)}/super-timeline/promote`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ eventIds })
    }).then(r => r.json().then(j => ({ ok: r.ok, j })))
      .then(({ ok, j }) => {
        if (!stillHere()) return;
        if (!ok || j.error) { if (msg) { msg.style.color = "var(--badge-danger-text)"; msg.textContent = "promote failed: " + (j.error || "failed"); } return; }
        eventIds.forEach(id => superPromote.delete(id)); // only what was sent; a box ticked meanwhile stays
        if (msg) { msg.style.color = "var(--text-muted)"; msg.textContent = `promoted ${j.promoted} → forensic timeline (synthesis may run)`; }
        loadSuperTimeline(caseId);
      })
      .catch(e => { if (stillHere() && msg) { msg.style.color = "var(--badge-danger-text)"; msg.textContent = "promote failed: " + e.message + " — restart the companion server if this 404s"; } })
      .finally(() => { if (superPromoteInFlight === gen) superPromoteInFlight = null; });
  }

  // --- Saved timeframes (the dwell-windows store: label + start + end) ----------
  let tfCase = null, tfSeq = 0; // #2904: whose timeframes are listed (cleared at a switch); newest load paints
  function paintTimeframes(list) {
    superSavedTimeframes = Array.isArray(list) ? list : [];
    const sel = document.getElementById("stTimeframe");
    if (!sel) return;
    const cur = sel.value;
    sel.innerHTML = `<option value="">— none —</option>` + superSavedTimeframes.map(w =>
      `<option value="${escAttr(w.id)}">${esc(w.label)}</option>`).join("");
    sel.value = cur;
  }
  const tfReset = (c) => (c === null || c !== tfCase) && ((tfSeq++, superCaseGen++, tfCase = c), stAiFree(), c !== null && scopeSuperFiltersToCase(c), paintTimeframes([])); // #2915/#2933 a cancel; #2940 another case: a new visit at the switch (A's ticked rows can never be promoted into it)
  function loadSavedTimeframes(caseId) {
    caseId = caseId || superCaseId();
    if (!caseId || caseId !== superCaseId()) return; // none open, or a late caller for a case left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(tfReset);
    if (tfCase !== caseId) { tfCase = caseId; paintTimeframes([]); }
    const seq = ++tfSeq;
    fetch(`/cases/${encodeURIComponent(caseId)}/dwell-windows`).then(r => r.json())
      .then(list => seq === tfSeq && caseId === superCaseId() && paintTimeframes(list)).catch(() => {});
  }

  function applyTimeframe() {
    const sel = document.getElementById("stTimeframe");
    if (!sel) return;
    const w = superSavedTimeframes.find(x => x.id === sel.value);
    if (!w) return;
    const f = document.getElementById("stFrom"), t = document.getElementById("stTo");
    if (f) f.value = isoToUtcInput(w.start);
    if (t) t.value = isoToUtcInput(w.end);
    superPage(0);
    // Apply the saved dwell-window as the GLOBAL time scope too (#83): zoomToTimeWindow reuses the
    // same filterFrom/filterTo brush path the swimlane and search-bar dates use, so the asset/evidence
    // graphs, Kill Chain and Attack Phases all narrow to the window — not just the super-timeline page.
    zoomToTimeWindow(w.start || null, w.end || null);
  }

  // Transient inline confirmation next to the "Save current range" button (first line), auto-clearing
  // after 5s so it never occupies its own line or lingers.
  let superSaveMsgTimer = null;
  function superSaveMsg(text, ok) {
    const el = document.getElementById("stSaveMsg");
    if (!el) return;
    if (superSaveMsgTimer) { clearTimeout(superSaveMsgTimer); superSaveMsgTimer = null; }
    el.style.color = ok ? "var(--badge-success-text)" : "var(--badge-danger-text)";
    el.textContent = text;
    superSaveMsgTimer = setTimeout(() => { el.textContent = ""; superSaveMsgTimer = null; }, 5000);
  }

  // Clear the From/To time scope (and reset the saved-timeframe dropdown) → show the whole timeline.
  function clearSuperTime() {
    const f = document.getElementById("stFrom"), t = document.getElementById("stTo"), tf = document.getElementById("stTimeframe");
    if (f) f.value = "";
    if (t) t.value = "";
    if (tf) tf.value = "";
    superPage(0);
  }

  function saveTimeframe() {
    const caseId = superCaseId();
    if (!caseId) { superSaveMsg("open a case first", false); return; }
    const start = utcInputToIso((document.getElementById("stFrom") || {}).value || "");
    const end = utcInputToIso((document.getElementById("stTo") || {}).value || "");
    // Check the range before the name prompt (#2067): the server rejects it anyway, but only after
    // a wasted prompt and with "start"/"end" wording the From/To inputs never show. Server check stays.
    if (!start || !end) { superSaveMsg("Set both From and To before saving a timeframe", false); return; }
    if (Date.parse(end) < Date.parse(start)) { superSaveMsg("To must be after From", false); return; }
    const label = window.prompt("Name this timeframe (e.g. Attacker session 1):", "");
    if (!label) return;
    const live = stLive(caseId), say = (t, ok) => live() && superSaveMsg(t, ok); // #2937
    fetch(`/cases/${encodeURIComponent(caseId)}/dwell-windows`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ label, start, end })
    }).then(r => r.json().then(body => ({ ok: r.ok, body })))
      .then(({ ok, body }) => {
        if (!ok) { say((body && body.error) || "failed to save timeframe", false); return; }
        say("timeframe saved ✓", true);
        loadSavedTimeframes(caseId);
      }).catch(() => say("failed to save timeframe — restart the companion server if this 404s", false));
  }

  window.initSuperTimeline = initSuperTimeline;
  window.applyTimeframe = applyTimeframe;
  window.clearSuperTime = clearSuperTime;
  window.closeSuperCtxMenu = closeSuperCtxMenu;
  window.genStarredReport = genStarredReport;
  window.filterSuperTimelineToOrigin = filterSuperTimelineToOrigin;
  window.genViewSummary = genViewSummary;
  window.loadSavedStarredReport = loadSavedStarredReport;
  window.loadSavedTimeframes = loadSavedTimeframes;
  window.loadSuperTimeline = loadSuperTimeline;
  window.openSuperCtxMenu = openSuperCtxMenu;
  window.promoteSuperSelected = promoteSuperSelected;
  window.refreshSuperRows = refreshSuperRows;
  window.renderSuperTimeline = renderSuperTimeline;
  window.saveTimeframe = saveTimeframe;
  window.superBulkStar = superBulkStar;
  window.superBulkTag = superBulkTag;
  window.superCaseId = superCaseId;
  window.superQueryString = superQueryString; // #2491 (AI preview)
  window.superPage = superPage;
  window.superScopeToWindow = superScopeToWindow;
  window.toggleSuperPromote = toggleSuperPromote;
  window.toggleSuperSelectAll = toggleSuperSelectAll;
  window.toggleSuperStarredOnly = toggleSuperStarredOnly;
  window.toggleSuperTaggedOnly = toggleSuperTaggedOnly;
  window.toggleSuperHideCollector = toggleSuperHideCollector;
  window.toggleSuperGroupRepeats = toggleSuperGroupRepeats;
  // The two the page used to write directly.
  window.resetSuperPagination = () => { superOffset = 0; };
  window.setSuperLabelFilter = (label) => { superSelectedLabels = label ? new Set([label]) : new Set(); };
})();
