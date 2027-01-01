// IOC verdicts, de-duplication, display order and ATT&CK links (#415).
//
// NOT AN ES MODULE, AND NOT DEFERRED. See js/dashboard-escape.js for the whole argument; the
// short form is that dashboard.html's inline script calls these by bare name at 427 sites, one of
// them while the page is still parsing, so the declarations have to be real globals that exist
// before <script nonce> at line 6538 runs.
//
// worstIocVerdict() ranks malicious > suspicious > harmless > unknown and returns `undefined` for
// an IOC with no enrichments at all -- not "unknown". Callers distinguish "we looked and found
// nothing" from "we never looked", and the tests pin that difference.

// Threat-intel enrichment badges for an IOC (VirusTotal / MalwareBazaar / AbuseIPDB).
// Theme tokens, not hex (#2492): unchanged in the dark theme, readable in the light one.
function verdictColor(v) {
  return v === "malicious"
    ? "var(--c-ff6b6b)"
    : v === "suspicious"
      ? "var(--c-ffd93b)"
      : v === "harmless"
        ? "var(--c-6bcb77)"
        : "var(--c-9aa4b2)";
}

// Link a MITRE technique id (T1059 / T1059.001) to its attack.mitre.org page.
function attackUrl(id) {
  const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(String(id).trim().toUpperCase());
  if (!m) return null;
  return m[2] ? `https://attack.mitre.org/techniques/T${m[1]}/${m[2]}/` : `https://attack.mitre.org/techniques/T${m[1]}/`;
}

function mitreLinks(ids) {
  return (ids || []).map(id => {
    const u = attackUrl(id);
    return u ? `<a href="${escAttr(u)}" target="_blank" rel="noopener" data-safe-style="color:var(--accent)">${esc(id)}</a>` : esc(id);
  }).join(", ");
}

// Worst threat-intel verdict across an IOC's enrichments (mirrors the server-side helper in
// assetGraph.ts — no client-side equivalent existed to reuse).
function worstIocVerdict(ioc) {
  const order = ["malicious", "suspicious", "harmless", "unknown"];
  let best;
  for (const e of (ioc.enrichments || [])) {
    if (best === undefined || order.indexOf(e.verdict) < order.indexOf(best)) best = e.verdict;
  }
  return best;
}

// True when the score line already shows this tag (matched as a bounded token, so "US" isn't
// matched inside "Russia") — used to drop redundant context chips: the IP-infrastructure
// providers (GeoIP/WHOIS/…) put the same country/ASN/org in both score and tags.
function scoreCoversTag(score, tag) {
  const t = String(tag || "").trim();
  if (!t) return true;
  const re = t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|[^a-z0-9])${re}([^a-z0-9]|$)`, "i").test(score);
}

// #933 item 18: MISP / OpenCTI / YETI RELAY records other parties created. Their badge says who the
// record names as creator — or that it names nobody (a pre-change record, or an event with no
// org). Aggregate / first-party providers are the origin themselves and get no suffix.
const RELAY_PROVIDERS = new Set(["misp", "opencti", "yeti"]);
function originSuffix(e) {
  const isRelay = e.originKind === "relay" || (!e.originKind && RELAY_PROVIDERS.has(String(e.provider || e.source || "").toLowerCase()));
  if (!isRelay) return "";
  const names = (e.origins || []).filter(n => typeof n === "string" && n.trim());
  if (!names.length) return " — origin not recorded";
  const more = e.moreOrigins > 0 ? ` +${e.moreOrigins} more` : "";
  return ` — created by ${esc(names.join(", "))}${more}`;
}

// The provider's dated facts as the badge shows them (#933 item 19): the visible chip names the
// one fact that dates the verdict (VirusTotal's latest scan; AbuseIPDB's report window); the title
// lists every fact and the lookup time. Raw facts only — no relation to the case time is computed
// here; a date is the first ten characters of an ISO string, so nothing else reaches the attribute.
function intelWhenChip(e) {
  const t = e.temporal || {};
  const day = (iso) => (typeof iso === "string" && /^\d{4}-\d{2}-\d{2}/.test(iso) ? iso.slice(0, 10) : "");
  const facts = [];
  if (day(t.verdictMeasuredAt)) facts.push(`verdict measured by the latest scan: ${day(t.verdictMeasuredAt)}`);
  if (day(t.firstSubmittedAt)) facts.push(`first submitted to the provider: ${day(t.firstSubmittedAt)} (a submission date, not when it came to exist)`);
  if (day(t.recordUpdatedAt)) facts.push(`record last updated: ${day(t.recordUpdatedAt)} (not an observation)`);
  if (t.queryWindow && day(t.queryWindow.from) && day(t.queryWindow.to)) facts.push(`reports counted over the window ${day(t.queryWindow.from)} → ${day(t.queryWindow.to)}${typeof t.reportCount === "number" ? ` (${t.reportCount} reports)` : ""}`);
  if (day(t.lastReportAt)) facts.push(`latest report: ${day(t.lastReportAt)}`);
  const fetched = day(e.fetchedAt) ? `lookup ran ${day(e.fetchedAt)}` : "";
  if (day(e.validity && e.validity.until)) facts.push(`valid until ${day(e.validity.until)}`);
  // The credit the provider's data licence asks for (CC BY 4.0 needs one, with a link).
  const licence = typeof e.licence === "string" ? e.licence.trim() : "";
  const title = [...facts, fetched, facts.length ? "" : "the provider reports no dates: current reputation, not evidence about the time of the case", licence].filter(Boolean).join("; ");
  const chip = day(t.verdictMeasuredAt)
    ? ` · scan ${esc(day(t.verdictMeasuredAt))}`
    : t.queryWindow && day(t.queryWindow.from)
      ? ` · window ${esc(day(t.queryWindow.from))}→${esc(day(t.queryWindow.to))}`
      : day(e.fetchedAt) && e.verdict !== "unknown"
        ? ` · looked up ${esc(day(e.fetchedAt))}`
        : "";
  return { chip, title };
}

// Service fingerprints (#3168): the matches behind an "Athar (via Shodan)" row, one line each. Every
// value but the rule fields came from what the service returned to Shodan, so all of it is escaped.
// A link is drawn only to the pinned Athar repository on GitHub, never from a value Shodan supplied.
// The rule author is on every line: the Detection Rule License 1.1 asks for it on every match.
const ATHAR_LINK_PREFIX = "https://github.com/Athar-HQ/Athar/blob/";
const FINGERPRINT_LINES_MAX = 20;
function atharHref(u) {
  return typeof u === "string" && u.startsWith(ATHAR_LINK_PREFIX) && !/[\s"'<>\\]/.test(u) ? u : "";
}
// What the verdict did to the events linked to the IP (#3169): "N raised to High; P of M promoted".
function atharEventsLine(rec) {
  if (!rec || typeof rec !== "object") return "";
  const n = (v) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
  const of = `${n(rec.promoted)} of ${n(rec.total)}${rec.totalIsLowerBound ? "+" : ""}`;
  return `<span class="athar-events" data-safe-style="display:block">Linked events: ${n(rec.raised)} raised to High; ${esc(of)} raw events promoted at Medium</span>`;
}
function fingerprintLines(e, atharEvents) {
  const fps = Array.isArray(e.fingerprints) ? e.fingerprints : [];
  if (!fps.length) return "";
  const day = (iso) => (typeof iso === "string" && /^\d{4}-\d{2}-\d{2}/.test(iso) ? iso.slice(0, 10) : "");
  const link = (href, text) => (href ? `<a href="${escAttr(href)}" target="_blank" rel="noopener">${esc(text)}</a>` : esc(text));
  const lines = fps.slice(0, FINGERPRINT_LINES_MAX).map((f) => {
    const extracted = f.extracted && typeof f.extracted === "object" ? f.extracted : {};
    const label = f.product || extracted.brand || f.family || f.ruleTitle;
    const extra = Object.entries(extracted)
      .filter(([k]) => !(k === "brand" && !f.product && label === extracted.brand))
      .map(([k, v]) => `${k}=${v}`).join(", ");
    const port = typeof f.port === "number" ? ` · port ${f.port}` : "";
    const seen = day(f.seenAt) ? ` · seen by Shodan ${esc(day(f.seenAt))}` : "";
    const licence = f.licence ? ` · ${link(atharHref(f.licenceUrl), f.licence)}` : "";
    return `<span class="athar-fp-line" data-safe-style="display:block">${esc(label)}${extra ? ` (${esc(extra)})` : ""} · ${esc(f.category)}, ${esc(f.confidence)}${port}${seen} · rule ${link(atharHref(f.ruleUrl), f.ruleTitle)} by ${esc(f.author || "author not stated")}${licence}</span>`;
  });
  const more = fps.length > FINGERPRINT_LINES_MAX ? `<span data-safe-style="display:block">+${fps.length - FINGERPRINT_LINES_MAX} more</span>` : "";
  return `<span class="athar-fp" data-safe-style="display:block;font-size:11px;color:var(--text-faint);margin:2px 0 2px 8px">`
    + `<span data-safe-style="display:block">From Shodan's stored record of this IP — not a live check.</span>${lines.join("")}${more}${e.verdict === "suspicious" ? atharEventsLine(atharEvents) : ""}</span>`;
}

// Providers whose last check of this IOC did not complete (an error, or a provider paused on its
// daily quota): named with the reason, which says when a paused provider resumes. At most three.
function notCheckedLine(ioc) {
  const errs = Object.entries(ioc.intelChecks || {}).filter(([, c]) => c && c.outcome === "error").slice(0, 3);
  // The customer's own machine or domain: no outside service is ever asked about it (internalName.ts).
  const held = (ioc.intelChecks || {})["internal-name"]
    ? ` <span class="intel-not-checked" data-safe-style="color:var(--text-faint);font-size:11px">· not looked up outside: internal name</span>`
    : "";
  if (!errs.length) return held;
  const parts = errs.map(([k, c]) => `${esc(String(k).replace("|", " / "))} not checked${c.detail ? ` (${esc(String(c.detail).slice(0, 160))})` : ""}`);
  return ` <span class="intel-not-checked" data-safe-style="color:var(--text-faint);font-size:11px">· ${parts.join("; ")}</span>${held}`;
}

function enrichBadges(ioc) {
  const notChecked = notCheckedLine(ioc);
  if (!ioc.enrichments) return notChecked; // not enriched yet (only a provider that could not check it is named)
  if (!ioc.enrichments.length)
    return (ioc.enrichedBy || []).length || !notChecked
      ? ` <span data-safe-style="color:var(--text-faint);font-size:11px">· checked, no intel</span>${notChecked}`
      : notChecked;
  return " " + ioc.enrichments.map(e => {
    const c = verdictColor(e.verdict);
    const score = e.score ? String(e.score) : "";
    // Drop tag chips already present in the score so they don't read as duplicated.
    const shownTags = (e.tags || []).filter(t => !scoreCoversTag(score, t)).slice(0, 3);
    const tags = shownTags.length ? ` — ${esc(shownTags.join(", "))}` : "";
    // The IP-infrastructure providers (Reverse DNS / WHOIS / GeoIP / Shodan) return verdict
    // "unknown" because they give CONTEXT, not a threat call. When there's data to show, omit
    // the literal "unknown" so the badge reads as info — not "we don't know".
    const asContext = e.verdict === "unknown" && (score || tags);
    // WHEN the verdict applies (#933 item 19): a visible chip from the provider's own dated facts
    // and a title with every fact — a verdict never shows without its date.
    const when = intelWhenChip(e);
    const label = asContext
      ? `${esc(e.source)}${score ? `: ${esc(score)}` : ""}${tags}`
      : `${esc(e.source)}: ${esc(e.verdict)}${score ? ` (${esc(score)})` : ""}${originSuffix(e)}${tags}${when.chip}`;
    const inner = `<span title="${escAttr(when.title)}" data-safe-style="display:inline-block;vertical-align:middle;color:${c};border:1px solid ${c};border-radius:4px;padding:0 6px;font-size:11px;white-space:normal;word-break:break-word">${label}</span>`;
    const badge = e.link ? `<a href="${escAttr(e.link)}" target="_blank" rel="noopener" data-safe-style="text-decoration:none">${inner}</a>` : inner;
    return badge + fingerprintLines(e, ioc.atharEvents);
  }).join(" ") + notChecked;
}

// Render the IOC list. Extracted from render() so paintIocImportMeta() can re-render it to paint
// the "new since last import" highlight (green accent + NEW badge) without a full state re-render.
// An IOC is "flagged" when any enrichment engine returned a malicious or suspicious verdict.
function iocFlagged(i) {
  return (i.enrichments || []).some(e => e.verdict === "malicious" || e.verdict === "suspicious");
}

// A case file can end up with more than one IOC row sharing the same id (a known bug where
// concurrent imports racing on the same case's state can each assign the same next-sequential
// id before either save lands — see server-side state locking). Collapse those here as a
// display-layer safety net so a stale/corrupted case doesn't show visible duplicates; the fix
// for the underlying data is a separate server-side de-dup, not this render function's job.
function dedupeIocsById(iocs) {
  const seen = new Set();
  const out = [];
  for (const i of iocs) {
    const key = i.id || `${i.type}:${i.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(i);
  }
  return out;
}

// Deterministic display order — grouped by type, then alphabetical by value — instead of raw
// insertion/id order (which is meaningless to an analyst and buries duplicates at the tail).
// The two comparers are built once: localeCompare() with options builds a new one on EVERY call, which
// cost over 100 ms per redraw on a few thousand IOCs. The order they give is the same.
const iocTypeOrder = new Intl.Collator();
const iocValueOrder = new Intl.Collator(undefined, { sensitivity: "base" });
function sortIocsForDisplay(iocs) {
  return [...iocs].sort((a, b) =>
    iocTypeOrder.compare(a.type || "", b.type || "") || iocValueOrder.compare(a.value || "", b.value || ""));
}

// The IOC panel's three "noise" lenses, applied in two layers so that the lenses which depend on
// how far the CASE has got can stand down, while the exclusions that record a JUDGEMENT cannot.
//
// All three default ON. On a fresh case nothing has been enriched, corroborated or flagged yet, so
// "Hide FP/no-intel" and "Signal only" each match nothing on their own terms and together hid every
// IOC the import had just extracted — the heading counted seven and the body listed none, which
// reads as a broken panel rather than an active filter (#876).
//
// The line is NOT product-default vs analyst-set, which is where an earlier version of this drew it
// and got it wrong: "Hide FP/no-intel" is one toggle carrying two very different things. Dropping
// an IOC because nothing has enriched it yet is a statement about the case; dropping one the
// analyst marked false positive is a statement about that IOC, and restoring it would put it back
// in front of the analyst AND back into the bulk copy / enrich / hunt actions. So the fallback
// returns the FLOOR — the list with the judgement-bearing exclusions still applied — never the raw
// list. A case whose only IOCs are false positives, or are all system paths, correctly shows none.
//
// The filters the analyst sets elsewhere (search text, type facets, corroboration, provenance,
// flagged-only) are applied by the caller before this runs and are never touched here.
//
// `suppressed` tells the caller the enrichment-dependent lenses stood down, so the panel can say so
// rather than silently appearing to ignore its own toggles.
function applyIocNoiseFilters(list, opts) {
  const o = opts || {};
  const isFalsePositive = o.isFalsePositive || (() => false);
  const isFlagged = o.isFlagged || (() => false);
  const corroboration = o.corroboration || (() => 0);
  const isSystemPath = o.isSystemPath || (() => false);
  const enriched = (i) => Array.isArray(i.enrichments) && i.enrichments.length > 0;
  // "No intel" is a finished check: an IOC a provider could not check (an error, a quota pause) stays
  // visible, so the row that says when that provider resumes is not hidden by the default filter.
  const checkPending = (i) => Object.values(i.intelChecks || {}).some((c) => c && c.outcome === "error");
  const neverEnriched = (i) => Array.isArray(i.enrichments) && i.enrichments.length === 0 && !checkPending(i);

  // The floor: exclusions that survive the fallback because they are not about how far the case has
  // got. A false-positive mark is a judgement the analyst made about THAT IOC — no amount of
  // missing enrichment turns it back into an indicator, and restoring it would also hand it back to
  // the bulk copy / enrich / hunt actions. The system-path lens is a category the analyst chose to
  // hide and one that genuinely matched, so "nothing to show" is the honest answer there; the panel
  // already offers the toggle.
  let floor = list;
  if (o.hideFpNoIntel) floor = floor.filter((i) => !isFalsePositive(i));
  if (o.hideSystemPaths) floor = floor.filter((i) => !isSystemPath(i));

  // Above the floor sit the two lenses that only ask how far enrichment has got. On a fresh case
  // neither can match anything, which is why they must be able to stand down.
  // `isPinnedSignal` (#2543): an IOC extracted from a High/Critical event, or one the analyst
  // labelled, is signal even with no threat-intel verdict (a cloud principal never gets one).
  const isPinnedSignal = o.isPinnedSignal || (() => false);
  let out = floor;
  if (o.hideFpNoIntel) out = out.filter((i) => !neverEnriched(i));
  if (o.showSignalIocsOnly)
    out = out.filter((i) => isPinnedSignal(i) || isFlagged(i) || corroboration(i) >= 2 || enriched(i));

  // Fall back to the FLOOR, never to the raw list.
  if (!out.length && floor.length) return { visible: floor, suppressed: true };
  return { visible: out, suppressed: false };
}

// #2543: the ids of the High/Critical events in a timeline, and whether an IOC was extracted from
// one of them (its `extractedFrom` link — the importer's own event id). Never a text match and never
// "any linked event": every binary hash is an IOC and process rows carry MITRE tags.
function highSeverityEventIds(events) {
  const out = new Set();
  for (const e of events || []) if (e && (e.severity === "High" || e.severity === "Critical")) out.add(e.id);
  return out;
}
function iocLinkedToHighEvent(i, highIds) {
  return Array.isArray(i && i.extractedFrom) && i.extractedFrom.some((id) => highIds.has(id));
}
// The panel's `isPinnedSignal` predicate: extracted from a High/Critical event of the case's forensic
// timeline, or carrying an analyst label (attributionOf returns the label, or null).
function iocPinnedSignal(state, attributionOf) {
  const highIds = highSeverityEventIds(state && state.forensicTimeline);
  return (i) => iocLinkedToHighEvent(i, highIds) || (typeof attributionOf === "function" && !!attributionOf(i));
}

// THE IOC PANEL'S EMPTY-STATE SENTENCE (#2468), plain text. With "Flagged only" on, every empty
// list used to say "enrich the IOCs first" — even when flagged IOCs existed and a provenance, type
// or other lens had hidden them. The enrichment hint now covers only the case it describes (Flagged
// on, nothing flagged at all); every other empty list names the lenses that are on.
// o: { total, flaggedOnly, flaggedTotal, lenses: string[] (active lens names), noise: boolean }
function iocEmptyStateText(o) {
  if (!(o.total > 0)) return "No IOCs yet";
  if (o.flaggedOnly && !(o.flaggedTotal > 0))
    return "No malicious/suspicious IOCs — enrich the IOCs first, or none came back flagged.";
  const lenses = Array.isArray(o.lenses) ? o.lenses.filter(Boolean) : [];
  const named = lenses.length ? ` (active: ${lenses.join(", ")})` : "";
  const noise = o.noise ? " Turn off “Signal only” / “Hide FP/no-intel” / “Hide OS system paths” to see everything." : "";
  return `No IOCs match the filter${named}.${noise}`;
}

// Said out loud when the lenses above stand down, because their toggles still read as ON: without
// it the panel looks like it is ignoring its own filters. Empty string when nothing was suppressed.
function iocNoiseNoticeHtml(suppressed, shown) {
  if (!suppressed) return "";
  return `<div class="ioc-noise-notice">Showing ${shown} IOC${shown !== 1 ? "s" : ""} — ` +
    `\u201CSignal only\u201D / \u201CHide FP/no-intel\u201D / \u201CHide OS system paths\u201D would have hidden ` +
    `every one. Enrich the IOCs to make those filters meaningful.</div>`;
}

// The IOC pager's page rule (#1649). The page resets only when what the analyst FILTERS ON
// changes — never on a refresh. A websocket state push, or an IOC metadata loader landing, re-draws
// the list too, and each of those used to throw an analyst who had clicked Next back to page 1.
//
// The key is the analyst's choices, never today's data: keying on "hidden types that are present"
// would reset the page when a refresh removed every IOC of a hidden type. JSON over a fixed shape,
// arrays sorted, so no value can forge another state with a separator. A lens whose module failed
// to load reads as its no-filter default.
function iocFilterKey(f) {
  const sorted = (a) => (Array.isArray(a) ? a.map(String).sort() : []);
  const scope = f.scope || {};
  return JSON.stringify([
    String(f.caseId || ""), scope.start || null, scope.end || null, String(f.search || ""),
    sorted(f.excludeTerms), !!f.flaggedOnly, sorted(f.hiddenTypes), Number(f.corroboration) || 0,
    f.provenance || "all", Number(f.risk) || 0, !!f.hideFpNoIntel, !!f.signalOnly, !!f.hideSystemPaths,
  ]);
}

// Which page a render lands on, and the slice it shows. pageSize 0 means All.
function resolveIocPage(p) {
  const total = Math.max(0, p.total | 0);
  const size = p.pageSize > 0 ? p.pageSize : 0;
  const totalPages = size > 0 ? Math.max(1, Math.ceil(total / size)) : 1;
  let page = p.lastKey === null || p.lastKey === undefined || p.key !== p.lastKey ? 0 : p.page | 0;
  page = Math.min(Math.max(0, page), totalPages - 1);
  const start = size > 0 ? page * size : 0;
  const end = size > 0 ? Math.min(start + size, total) : total;
  return { page, totalPages, start, end };
}

// Published for the inline script and the other helper modules. EVERY function this file
// defines is listed: a helper that stays private here but is still called by name from
// dashboard.html is a ReferenceError, which is the mistake #414 shipped and then fixed.
window.DfirIoc = {
  verdictColor,
  intelWhenChip,
  attackUrl,
  mitreLinks,
  worstIocVerdict,
  iocFlagged,
  dedupeIocsById,
  sortIocsForDisplay,
  applyIocNoiseFilters,
  highSeverityEventIds,
  iocLinkedToHighEvent,
  iocPinnedSignal,
  iocNoiseNoticeHtml,
  iocEmptyStateText,
  iocFilterKey,
  resolveIocPage,
  scoreCoversTag,
  originSuffix,
  enrichBadges,
  atharHref,
  atharEventsLine,
  fingerprintLines,
  notCheckedLine,
};
