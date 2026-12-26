// The dashboard's search, exclude and relevance predicates (#415).
//
// NOT AN ES MODULE, AND NOT DEFERRED. See js/dashboard-escape.js for the whole argument; the
// short form is that dashboard.html's inline script calls these by bare name at 427 sites, one of
// them while the page is still parsing, so the declarations have to be real globals that exist
// before <script nonce> at line 6538 runs.
//
// Four families of "does this row match the box" -- events, IOCs, findings and false-positive
// marks -- plus the time-range test, the low-signal heuristic and the origin facets. Every one is
// a pure function of the row and the query, which is why they could move ahead of the 791
// functions that are entangled with the shared globals (see docs/adr/0001-dashboard-state.md).
//
// realSourceCount() is the shared corroboration unit and lives here rather than in
// dashboard-text.js because isLowSignalEvent() is its only caller-of-consequence: it drops the
// "unknown source" placeholder AND dedups, so a repeated source name cannot fake corroboration.

// Count of DISTINCT real tool sources backing an item (drops the "unknown source" placeholder; dedups
// so a repeated source name can't inflate the count), the unit the corroboration lens counts. When a
// `hidden` set is passed, sources unchecked in the Sources filter are excluded — so the lens counts
// only the tools the analyst is currently looking at (the two filters compose as one question).
// `hidden` is anything with a `.has()` — a Set, or DfirFacets.<facet>.matcher(). Deliberately not
// typed to a Set: the caller hands over a read-only view precisely so this cannot write.
function realSourceCount(sources, hidden) {
  const set = new Set();
  for (const s of (sources || [])) if (s && s !== "unknown source" && !(hidden && hidden.has(s))) set.add(s);
  return set.size;
}

// --- Search/filter helpers (mirror companion/src/analysis/searchFilter.ts) ---------
// Parts of the canonical envelope that describe the MAPPING, not the event. rawFieldMap's VALUES
// are field names ({ "process.commandLine": ["commandLine"] }), so flattening them would make
// "commandLine" or "timestamp" match every event that merely has such a field. Mirrors
// CANONICAL_METADATA_KEYS in companion/src/analysis/searchFilter.ts.
var _CANON_META = ["rawFieldMap", "derivationMap", "confidenceMap", "producer", "fieldProvenance",
  "fieldProvenanceDefaults", "evidence", "schemaVersion", "precision", "clockConfidence", "timezone"];

// Every scalar VALUE inside the canonical envelope. Values only, never keys.
function _canonValues(v, out, depth) {
  depth = depth || 0;
  if (v == null || depth > 8) return;
  if (typeof v === "string" || typeof v === "number") { out.push(String(v)); return; }
  if (Array.isArray(v)) { for (var i = 0; i < v.length; i++) _canonValues(v[i], out, depth + 1); return; }
  if (typeof v === "object") {
    for (var k in v) {
      if (!Object.prototype.hasOwnProperty.call(v, k)) continue;
      if (_CANON_META.indexOf(k) !== -1) continue;
      _canonValues(v[k], out, depth + 1);
    }
  }
}

// Every searchable VALUE on an event (#928). MUST stay in step with eventSearchParts() in
// companion/src/analysis/searchFilter.ts: the server answers the search and this filter runs over
// its reply, so a value the server matches on and this one does not would make rows arrive and
// then vanish. A LIST, not one joined string — joining let a term straddle two values, which no
// server-side query can reproduce.
function _evSearchParts(e) {
  var parts = [e.description, e.message, e.asset, e.path, e.processName, e.parentName,
    e.artifactName, e.commandLine, e.sha256, e.md5,
    // Recovered plaintext of an obfuscated command (#97) — shown in the event details, so it is
    // read and then searched for. Kept in step with eventSearchParts() on the server.
    e.deobfuscated && e.deobfuscated.decoded]
    .concat(e.sources || []).concat(e.mitreTechniques || [])
    .filter(function (v) { return typeof v === "string" && v.length; });
  _canonValues(e.canonical, parts);
  return parts.map(function (v) { return v.toLowerCase(); });
}

function _evMatchesSearch(e, q) {
  if (!q) return true;
  return _evSearchParts(e).some(function (p) { return p.indexOf(q) !== -1; });
}

// The pre-#928 four-field match, kept as the EXCLUDE predicate only. Widening search is the point
// of #928; widening exclude would silently make every SAVED exclude chip hide more evidence than
// the analyst asked it to, which is the failure that matters in DFIR. See searchFilter.ts.
function _evMatchesNarrow(e, q) {
  return (e.description || "").toLowerCase().includes(q) ||
    (e.asset || "").toLowerCase().includes(q) ||
    (e.mitreTechniques || []).some(t => t.toLowerCase().includes(q)) ||
    (e.sources || []).some(s => (s || "").toLowerCase().includes(q));
}

function _iocMatchesSearch(i, q) {
  return (i.value || "").toLowerCase().includes(q) || (i.type || "").toLowerCase().includes(q) ||
    (i.note || "").toLowerCase().includes(q) ||
    (i.aliasValues || []).some(v => (v || "").toLowerCase().includes(q));
}

// Narrow value+type match, the IOC EXCLUDE predicate only (see _evMatchesNarrow).
function _iocMatchesNarrow(i, q) {
  return (i.value || "").toLowerCase().includes(q) || (i.type || "").toLowerCase().includes(q);
}

function _findingMatchesSearch(f, q) {
  return (f.title || "").toLowerCase().includes(q) ||
    (f.description || "").toLowerCase().includes(q) ||
    (f.mitreTechniques || []).some(t => t.toLowerCase().includes(q));
}

// Exclude filter (#216): true when the item matches ANY exclude term (mirrors
// companion/src/analysis/searchFilter.ts eventMatchesExclude/findingMatchesExclude/iocMatchesExclude).
function _evMatchesExclude(e, terms) { return terms.some(t => t && _evMatchesNarrow(e, t.toLowerCase())); }

function _iocMatchesExclude(i, terms) { return terms.some(t => t && _iocMatchesNarrow(i, t.toLowerCase())); }

function _findingMatchesExclude(f, terms) { return terms.some(t => t && _findingMatchesSearch(f, t.toLowerCase())); }

// False-positive marker search/exclude (filter-fp-panel): the global filter toolbar already scopes
// the Timeline/Findings/IOCs; mirror that for the False Positives panel so "search an IP" or an
// exclude term narrows it too. Matches against the marker's kind, ref (id/value/title), display
// label, reason and free-text note — there's no per-marker event timestamp, so the time-range
// inputs don't apply here.
function _fpMatchesSearch(m, q) {
  return (m.kind || "").toLowerCase().includes(q) ||
    (m.ref || "").toLowerCase().includes(q) ||
    (m.findingId || "").toLowerCase().includes(q) ||
    (m.label || "").toLowerCase().includes(q) ||
    (m.reason || "").toLowerCase().includes(q) ||
    (m.note || "").toLowerCase().includes(q);
}

function _fpMatchesExclude(m, terms) { return terms.some(t => t && _fpMatchesSearch(m, t.toLowerCase())); }

function _evMatchesTimeRange(e, from, to) {
  const ts = e.timestamp; if (!ts) return true;
  const t = Date.parse(ts); if (isNaN(t)) return true;
  if (from) { const f = Date.parse(from); if (!isNaN(f) && t < f) return false; }
  if (to)   { const u = Date.parse(to);   if (!isNaN(u) && t > u) return false; }
  return true;
}

// True for an id only a rule can mint: the client copy of isDeterministicFindingId and its register in
// companion/src/analysis/responseSchema.ts. deterministicFindingMint.test.ts pins the two together.
function isRuleFindingId(id) {
  if (typeof id !== "string") return false;
  const prefixes = ["f-auto-", "f-gap-", "f-defender-", "f-cmd-", "f-c2cfg-", "f-entrarisk-"];
  return id === "f-waves" || prefixes.some((p) => id.startsWith(p));
}

// Same match the server's applyFalsePositive uses (companion/src/analysis/falsePositive.ts)
// so a finding hides here under EXACTLY the conditions it will actually be dropped server-side.
//
// A finding a rule wrote (see isRuleFindingId) matches only on its exact title (#4170), so callers
// must pass the finding's id. Every other finding matches by substring, in both directions.
//
// `fpMarks` holds { ref, findingId } per finding mark, the ref trimmed and in lower case. A mark that
// carries a findingId (#4192) was put on one rule finding: it needs the exact title, and on a rule
// finding the same id as well, because rules write one title for two acts.
//
// BOTH EMPTY-STRING GUARDS BELONG TO THAT MIRRORING (#457), and each covers a different direction
// of the same hazard: the match is two-way substring, and "" is a substring of every string.
//
//   - an empty TITLE would match the first ref in the list, whatever it says -> the finding is
//     hidden here and, until #457, dropped from InvestigationState and the report too.
//   - an empty REF would match every title -> the whole Findings panel empties.
//
// The server guards the second by dropping empty marks in findingMarks and, since #457, the first by
// an early return. This function has to guard both, because it is handed the marks already built
// and cannot assume it was filtered. The empty ref is not reachable through the API today —
// POST /cases/:id/false-positive rejects a missing ref with a 400 — but the server defends against
// it anyway for markers loaded from storage, and a mirror that only holds for reachable inputs is
// not the claim the comment above makes.
function isFindingFalsePositive(title, fpMarks, id) {
  const t = String(title || "").trim().toLowerCase();
  if (!t) return false;
  const byRule = isRuleFindingId(id);
  return fpMarks.some(({ ref, findingId }) => {
    if (!ref) return false;
    if (t === ref) return !findingId || !byRule || findingId === id;
    return !findingId && !byRule && (t.includes(ref) || ref.includes(t));
  });
}

// The origin of a forensic event — the specific artifact when known, else the first tool in
// `sources`, else "Unknown". Mirrors the super-timeline's superOriginOf() so "origin" means the
// same thing (and shows the same facet values) in both timelines.
function ftOriginOf(e) { return e.artifactName || (Array.isArray(e.sources) && e.sources[0]) || "Unknown"; }

// Forensic origin filter (mirrors the source filter, but one level more specific — the artifact
// that produced the event, not just the tool): distinct origins across the in-scope timeline.
function originFacets(ft) {
  const set = new Set();
  for (const e of (ft || [])) set.add(ftOriginOf(e));
  return [...set].sort((a, b) => a.localeCompare(b));
}

// Low-relevance row flag (#75, client mirror of companion/src/analysis/eventRelevance.ts's
// scoreEventRelevance): Critical/High severity, a finding link, a structured hash/path/process-chain
// identity, an ATT&CK tag, or 2+ corroborating sources all clear it — what's left is Info-severity
// telemetry with none of those signals, the class of row least likely to matter to the story. A
// display hint only; it does not change what selectSynthesisEvents feeds to synthesis.
function isLowSignalEvent(e) {
  if (e.severity !== "Info") return false;
  if (e.relatedFindingIds && e.relatedFindingIds.length) return false;
  if (e.sha256 || e.md5 || e.path || e.processName || e.parentName || e.chainSignature) return false;
  if (e.mitreTechniques && e.mitreTechniques.length) return false;
  // realSourceCount() is the shared corroboration unit: it drops the "unknown source" placeholder
  // AND dedups, so a repeated source name can't fake corroboration and clear the flag. Called with
  // no `hidden` set on purpose — relevance is a property of the event, not of the analyst's current
  // source filter, so the chip must not appear/disappear as they toggle sources.
  return realSourceCount(e.sources) < 2;
}

function lowSignalChip(e) {
  if (!isLowSignalEvent(e)) return "";
  return `<span class="prev-chip lowsig-chip" title="Info-severity telemetry with no finding link, structured identity, ATT&amp;CK tag, or multi-source corroboration — likely low signal">🐇 low signal</span>`;
}

// Year-clamp (#739): the merge re-anchored this event's GUESSED year onto the case's dominant year.
// Sits under the timestamp, next to the clock-skew note, and says what the source actually carried.
//
// The skew note beside it is a READ-PATH projection the analyst can switch off; this one is
// PERSISTED, which is why it is warning-coloured rather than dim. Silence here is the #739 defect:
// on INC-2026-020 seventeen real 2025 timestamps were rewritten to 2026 with nothing on screen to
// say so, and the adjusted times went on to set the case's scope window.
function yearClampChip(e) {
  if (!e || !e.yearClampedFrom || e.yearClampedFrom === e.timestamp) return "";
  return `<div class="ev-yearclamp" title="This source carries no year of its own, so the import guessed one and the merge re-anchored it onto the case's dominant year. Imported as: ${escAttr(e.yearClampedFrom)}">📅 year adjusted from ${esc(e.yearClampedFrom)}</div>`;
}

// "Changed after first recorded" (#2141). A later import, AI pass or MCP agent rewrote this row's
// text or grade; the merge kept a short record of what it said before (companion/src/analysis/
// eventRevision.ts). Warning-coloured like the year chip: a finding may cite the earlier wording.
// The prior text is adversary-controlled, so every piece goes through esc/escAttr.
function revisedChip(e) {
  const list = (e && Array.isArray(e.revisions) && e.revisions) || [];
  if (!list.length) return "";
  const lines = list.map((r) => {
    const parts = [`${r.at || "?"} by ${r.source || "unknown source"}`];
    if (r.severity) parts.push(`severity ${r.severity.from} → ${r.severity.to}`);
    if (r.description) parts.push(`was: "${r.description.from}"`);
    return parts.join(" — ");
  });
  const dropped = Number(e.revisionsDropped) || 0;
  if (dropped) lines.splice(1, 0, `(${dropped} earlier change${dropped === 1 ? "" : "s"} not kept)`);
  const title = `A later merge changed this row after it was first recorded:\n${lines.join("\n")}`;
  const n = list.length + dropped;
  return `<div class="ev-revised" title="${escAttr(title)}">✎ changed after first recorded (${esc(String(n))}×)</div>`;
}

// Non-AI finding origins. Two DETERMINISTIC backfill passes run after AI synthesis and mint
// findings of their own, each with a prefixed, idempotent id minted in exactly one place:
//
//   f-auto-  companion/src/analysis/highSeverityFindings.ts — an in-scope Critical/High event
//            synthesis left with no finding, so a graded detection is never silently missed
//   f-gap-   companion/src/analysis/gapDetect.ts            — a window where EVERY source went
//            dark, the classic signature of cleared logs or a stopped collector
//
// These two prefixes identify findings the backfill passes mint — that is NOT the same claim as
// "everything else comes from AI synthesis". A synthesis finding's id is whatever the model
// returned, and it is never canonicalised server-side the way an IOC id is. Since #787 the model
// can no longer INVENT one of these, though: mergeDelta renames a reserved id the case does not
// already hold to `f-model-<original>` before it is stored (renameForgedFindingIds, in
// companion/src/analysis/responseSchema.ts), so a prefix reaching this function is the backfill's
// own work. What the model may still do is UPDATE a finding a backfill really minted, by returning
// its id — both prompts ask for exactly that — and such a row is correctly classified as a
// backfill, because that is what it is. On a noisy import these backfills can outnumber the AI's
// real conclusions, which is what the lens is for. The id is the classifier because it is already
// load-bearing: both generators derive it from their source events precisely so re-synthesis
// REFRESHES a backfill finding instead of duplicating it. That makes it a stable identity, and
// means no new field and no migration.
//
// The two prefixes below are a fourth copy of a list this module cannot import, so
// companion/tests/architecture/deterministicFindingMint.test.ts pins them to the constants the
// server mints from (#758). Without that, a rename server-side would leave these lenses matching
// an id the product no longer produces: the checkbox stops hiding anything, and says so nowhere.
//
// The trailing hyphen is part of each prefix on purpose — without it an AI finding id'd
// "f-automation" would read as a backfill and disappear from the panel.
function isAutoBackfillFinding(f) {
  return !!f && typeof f.id === "string" && f.id.startsWith("f-auto-");
}
function isGapFinding(f) {
  return !!f && typeof f.id === "string" && f.id.startsWith("f-gap-");
}

// The single question render() asks per finding. It exists as its own function rather than two
// inline clauses because render() is a 700-line DOM function with no behavioural test harness:
// as a pure function the four-row truth table is directly testable, and render's only obligation
// is to call it.
function findingPassesOriginLens(f, hideAuto, hideGap) {
  if (hideAuto && isAutoBackfillFinding(f)) return false;
  if (hideGap && isGapFinding(f)) return false;
  return true;
}

// The case MITRE table, completed from the techniques the surviving events carry (#893).
//
// THE CLIENT MIRROR OF src/analysis/eventTechniques.ts. It is a separate function rather than two
// dozen inline lines in render() for the same reason findingPassesOriginLens above is: render() is
// a 700-line DOM function with no behavioural harness, so a rule written inside it can only be
// checked by reading it. As a pure function it is run directly against the REAL server function in
// tests/dashboard/dashboardMitreParity.test.ts, which is what #918 asked for.
//
// `findings` MUST ALREADY HAVE THE FALSE-POSITIVE FILTER APPLIED. That is not a detail of the
// caller's convenience — it is half the rule. On the server the order is fixed and visible in one
// expression, withEventTechniques(applyFalsePositive(state, markers)) at reports/reportWriter.ts,
// so a technique whose only support was a finding the analyst just confirmed benign is gone from
// the table. Passing the raw state.findings here instead reproduces #917: the panel keeps a row
// the report has already dropped, until a background re-synthesis happens to land.
//
// Nothing is persisted. This is a VIEW over state, so dismissing an event takes effect on the next
// render and un-marking it brings the technique straight back, with no merge and nothing to heal.
//
// `names` is the id -> name map the /cases/:id/state payload carries (state.techniqueNames), built
// by techniqueNamesFor() from the SAME table analysis/attackTechniqueNames.ts names the server's
// rows with. It is passed in rather than kept here because a copy of that table in this file
// is exactly the second source of truth the parity suite exists to prevent. An id the map omits
// falls back to the bare id, which is what techniqueName() does with an id the table does not know
// — so the fallback is the same answer as the server's, not a different one.
function deriveMitreRows(findings, forensicTimeline, table, names) {
  const ft = forensicTimeline || [];
  const surviving = new Set((findings || []).map((f) => f.id));
  const carried = new Set(ft.flatMap((e) => e.mitreTechniques || []));
  // Copied, not aliased — the server's unionEventTechniques() hands back copies, and a caller that
  // edited a row in place would otherwise be editing the persisted state object. The links are
  // pruned to the surviving findings as the server prunes them (#938): a row that stays for another
  // reason must not cite a finding the analyst confirmed benign. A fresh array, never the state's.
  const rows = (table || [])
    .filter(
      (m) =>
        m.analystAccepted ||
        (m.findingIds || []).some((id) => surviving.has(id)) ||
        carried.has(m.id),
    )
    .map((m) => ({ ...m, findingIds: (m.findingIds || []).filter((id) => surviving.has(id)) }));
  const seen = new Set(rows.map((m) => m.id));
  for (const e of ft)
    for (const id of e.mitreTechniques || [])
      if (id && !seen.has(id)) {
        seen.add(id);
        const known = names && names[id];
        rows.push({ id, name: typeof known === "string" ? known : id, findingIds: [] });
      }
  return rows;
}

// Published for the inline script and the other helper modules. EVERY function this file
// defines is listed: a helper that stays private here but is still called by name from
// dashboard.html is a ReferenceError, which is the mistake #414 shipped and then fixed.
window.DfirFilters = {
  realSourceCount,
  yearClampChip,
  revisedChip,
  _canonValues,
  _evSearchParts,
  _evMatchesSearch,
  _evMatchesNarrow,
  _iocMatchesSearch,
  _iocMatchesNarrow,
  _findingMatchesSearch,
  _evMatchesExclude,
  _iocMatchesExclude,
  _findingMatchesExclude,
  _fpMatchesSearch,
  _fpMatchesExclude,
  _evMatchesTimeRange,
  isLowSignalEvent,
  lowSignalChip,
  isFindingFalsePositive,
  isRuleFindingId,
  isAutoBackfillFinding,
  isGapFinding,
  findingPassesOriginLens,
  deriveMitreRows,
  ftOriginOf,
  originFacets,
};
