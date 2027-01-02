import { isRuleFindingReason } from "./ruleFindingReasons.js";
import {
  citesEvents,
  renameForgedFindingIds,
  resolveCitedEventIds,
  type AnalysisDelta,
} from "./responseSchema.js";
import { combineMarkings } from "./tlp.js";
import { carryLaterEvidenceNote, withoutLaterEvidenceNote } from "./derivedNote.js";
import { keptOnRestate, withOwnFindingNotes } from "./otherFindingsNote.js";
import { cleanDescription } from "./correlate.js";
import { vendorNote } from "./ipHygiene.js";
import type {
  InvestigationState,
  Finding,
  IOC,
  Technique,
  ForensicEvent,
  CollectDirective,
} from "./stateTypes.js";
import { isPostureRow } from "./postureRows.js";
import { isAnalystWorkLog } from "./workLogFilter.js";
import { remapAbsorbedEventIds } from "./absorbedCitations.js";
import { toUtcIso } from "./timeUtc.js";
import { mergeKeyQuestions } from "./timeline/watsonQuestions.js";
import { keepWatsonItems, watsonItemsOf } from "./timeline/watsonItems.js";
import { applyWatsonVerdicts } from "./timeline/watsonVerdicts.js";
import { matchIocToExclude } from "./iocExclude.js";
import {
  firstMatchIndex,
  nextIocSeq,
  padIocId,
  unionExcludedRefs,
  type ExcludedIocRef,
} from "./iocMergeSupport.js";
import { oneLineNote, repairIocValue } from "./iocValue.js";
import { sanitizeUncertainties } from "./uncertainty.js";
import { mergeCanonicalEvents } from "./canonicalMerge.js";
import { annotateSightingsWithLabIntel, upsertLabIntel } from "./labIntel.js";
import { mergeHostRenameRecords } from "./hostRenameRecord.js";
import { mergePrincipalNames } from "./principalNames.js";
import { mergeNamedLocations } from "./namedLocations.js";
import { byEventTime } from "./forensicSort.js";
import { correlateWithTransfers } from "./webTransferFold.js";
import { fqdnOf, sameMachine } from "./correlateHost.js";
import { liftRaises, relayRaises } from "./attackerAddressRaise.js";
import { runTimelineChain } from "./timelineChain.js";
import { mergedSeverity, nextRevisions, revisionSource } from "./eventRevision.js";
import { mergeAnalystText } from "./analystEdits.js";
import { cleanCollectWindow } from "./collectWindow.js";

// Trim a raw collect directive (investigation-guidance #8) to its non-empty string fields; returns
// undefined when nothing useful is present, so an all-blank object isn't persisted.
function cleanCollect(raw: CollectDirective | undefined): CollectDirective | undefined {
  if (!raw) return undefined;
  const out: CollectDirective = {};
  const host = raw.host?.trim();
  const artifact = raw.artifact?.trim();
  const logSource = raw.logSource?.trim();
  const expectedOutcome = raw.expectedOutcome?.trim();
  if (host) out.host = host;
  if (artifact) out.artifact = artifact;
  if (logSource) out.logSource = logSource;
  if (expectedOutcome) out.expectedOutcome = expectedOutcome;
  if (Object.keys(out).length) Object.assign(out, cleanCollectWindow(raw.windowStart, raw.windowEnd)); // #3231
  return Object.keys(out).length ? out : undefined;
}

/** Whether `existing` is the FQDN of the bare name `incoming` gives — the more specific spelling stays. */
function keepsFqdn(existing: string | undefined, incoming: string): boolean {
  return !!fqdnOf(existing) && !fqdnOf(incoming) && sameMachine(existing, incoming);
}

function uniq(values: string[]): string[] {
  return Array.from(new Set(values));
}

// The per-merge context every mergeDelta stage reads (#1874: split out of stateMerge.ts so the stage
// modules and the incremental merge can share it without an import cycle).
export interface WindowContext {
  windowSequence: number;
  timestamp: string;
  sourceScreenshots: string[];
  // Analyst IOC merges (#82): duplicate value (lowercased) -> canonical IOC id it was folded
  // into. Consulted before the exact-value dedup below so a later window re-extracting the same
  // near-duplicate routes straight onto the canonical IOC instead of recreating the duplicate.
  iocAliases?: Record<string, string>;
  // Finding ids the case ALREADY holds, for the forged-provenance check (#787). Defaults to
  // `state.findings`, which is right for every caller merging into a live case. Synthesis is the
  // exception: it merges into a deliberately EMPTIED finding list (replaceConclusions), so without
  // this it would read every prior deterministic finding as newly invented and rename the model's
  // legitimate update to one — losing the finding the carry-forward exists to protect (#751).
  knownFindingIds?: ReadonlySet<string>;
  // The events a cited id may resolve onto (#1693). Defaults to what the merge will hold. Synthesis
  // passes the events its run was SHOWN — it already resolved against them at the top of the fold,
  // and resolving again against the whole timeline would link an out-of-window or analyst-rejected
  // event the fold deliberately left unresolved.
  knownEventIds?: ReadonlySet<string>;
  // Who made this merge's changes, for a row's revision record (#2141) when no import label says so.
  changeSource?: string;
  // Bare names the analyst dismissed as different machines from an FQDN of that name (#3248,
  // hostDuplicateDismissals.ts distinctBareHostsFrom): correlation keeps the two spellings apart.
  distinctBareHosts?: ReadonlySet<string>;
}

// The IOC stage of mergeDelta (#1874: its own module so the incremental merge runs the SAME code over
// the IOCs it fetched, instead of a copy that could drift).

export { nextIocSeq } from "./iocMergeSupport.js";
// The chain lives in timelineChain.ts (#2716); importers keep reading it from here.
export { runTimelineChain, timelinePasses, type TimelinePass } from "./timelineChain.js";

export interface IocMergeResult {
  iocs: IOC[];
  /** A finding's relatedIocs, rewritten to the canonical ids this merge assigned. */
  remapIocRefs: (ids: string[]) => string[];
  /** The excluded-indicator markers for the ids a finding cited (#2151); [] when none. */
  excludedRefsFor: (ids: string[]) => ExcludedIocRef[];
}

/**
 * Merge a delta's IOCs into `existing` (copied, never mutated). `startSeq`: the next canonical
 * sequence when `existing` is not every IOC of the case (the incremental merge passes it). The
 * duplicate lookup answers `iocs.find(...)` from first-index maps: a scan per incoming IOC made a
 * large import into a large case quadratic (#1874).
 */
export function mergeIocs(
  existing: readonly IOC[],
  delta: Pick<AnalysisDelta, "iocs">,
  ctx: Pick<WindowContext, "timestamp" | "iocAliases">,
  excludeRules: InvestigationState["iocExcludeRules"],
  startSeq?: number,
): IocMergeResult {
  const iocs: IOC[] = existing.map((i) => ({ ...i }));
  const lookup = firstMatchIndex(iocs);
  const iocIdRemap = new Map<string, string>();
  // Delta ids whose IOC was dropped (#2151): a marker when an exclude rule removed it, null when the
  // value was not an indicator at all. First occurrence wins, as for iocIdRemap below.
  const droppedIds = new Map<string, ExcludedIocRef | null>();
  const claimed = (id: string): boolean => iocIdRemap.has(id) || droppedIds.has(id);
  let nextSeq = startSeq ?? nextIocSeq(iocs);
  for (const rawIncoming of delta.iocs) {
    // Split any human annotation out of the value BEFORE anything keys on it (#177): the AI
    // extraction path routinely emits "10.10.20.15 (DC01)", which is not an IP — strict consumers
    // (MISP) reject it outright, exact-match correlation misses, and the dedup below would treat it
    // as a different indicator from a bare "10.10.20.15" already in the case. Returns null only for
    // values that cannot be an indicator at all (empty, multi-line, absurdly long — e.g. a whole
    // PowerShell help page mis-typed as an "ip"); those are dropped rather than persisted as noise.
    const repaired = repairIocValue(rawIncoming);
    if (!repaired) {
      if (!claimed(rawIncoming.id)) droppedIds.set(rawIncoming.id, null);
      continue;
    }
    const incoming = { ...rawIncoming, value: repaired.value };
    // Permanently excluded (per-case IOC Exclude List — e.g. ".lan"-style client hostname noise):
    // never create it, so it can never be enriched either (enrichIocs only ever sees state.iocs).
    // A finding citing it loses the id (it would resolve to nothing, or to an unrelated stored IOC
    // that happens to share the model's id) and keeps a marker naming the removed indicator (#2151).
    const rule = matchIocToExclude({ type: incoming.type, value: incoming.value }, excludeRules);
    if (rule) {
      if (!claimed(incoming.id))
        droppedIds.set(incoming.id, { value: incoming.value, type: incoming.type, ruleId: rule.id });
      continue;
    }
    // Case-insensitive: the same indicator (a hostname/domain especially) routinely arrives with
    // different casing across importers/rows (e.g. "DESKTOP-X" vs "desktop-x"), and an exact-match
    // comparison let those through as separate rows instead of collapsing into one (matches
    // applyDeobfuscation.ts's dedup, which was already case-insensitive).
    const incomingLower = incoming.value.toLowerCase();
    // An analyst-recorded alias (#82) takes precedence: a near-duplicate value that doesn't
    // exact-match anything currently in state.iocs (the merge already dropped the duplicate row)
    // still routes onto the canonical IOC it was merged into, rather than recreating it.
    const aliasTarget = ctx.iocAliases?.[incomingLower];
    const dup = lookup.find(incomingLower, aliasTarget);
    const canonical = dup ? dup.id : (aliasTarget ?? padIocId(nextSeq++));
    // The annotation the value carried, or — with none — what a published vendor range says about
    // the address (#1530). An analyst reading the IOC list then sees "vendor: Microsoft" beside a
    // service address instead of a bare quad that reads like a C2 lead.
    const incomingNote = oneLineNote(rawIncoming.note) || repaired.note || vendorNote(incoming.value);
    if (dup) {
      // Union (not overwrite): the same value can legitimately be extracted from
      // different source events across separate import runs — preserve every link.
      if (incoming.extractedFrom?.length) {
        const existingRefs = dup.extractedFrom ?? [];
        dup.extractedFrom = uniq([...existingRefs, ...incoming.extractedFrom]);
      }
      // Routed here via an alias, not an exact-value match: record the incoming value too, so
      // value-keyed lookups (assetGraph's byValue) resolve it without a second manual merge.
      if (
        (typeof dup.value !== "string" || dup.value.toLowerCase() !== incomingLower) &&
        !(dup.aliasValues ?? []).some((a) => a.toLowerCase() === incomingLower)
      ) {
        dup.aliasValues = [...(dup.aliasValues ?? []), incoming.value];
      }
      // The annotation the value carried is context the existing row may not have yet — keep the
      // first one seen rather than churning it on every re-import.
      if (incomingNote && !dup.note) dup.note = incomingNote;
      // #1266: an unmarked row is never demoted by a later marked sighting; a marked row is cleared
      // only by an EVENT-LINKED ordinary sighting (extractedFrom) — the one signal every model
      // delta has already had stripped (responseSchema.ts), so a model restating the value can't
      // un-mark it and quietly restore the MISP to_ids flag for a forged header.
      if (dup.provenance && !incoming.provenance && incoming.extractedFrom?.length) delete dup.provenance;
    } else {
      iocs.push({
        id: canonical,
        type: incoming.type,
        value: incoming.value,
        firstSeen: ctx.timestamp,
        ...(incoming.provenance ? { provenance: incoming.provenance } : {}),
        ...(incomingNote ? { note: incomingNote } : {}),
        ...(incoming.extractedFrom?.length ? { extractedFrom: [...incoming.extractedFrom] } : {}),
      });
    }
    // First occurrence wins: when the model reuses an id (e.g. "i2") across
    // multiple distinct IOCs, a finding's `relatedIocs: ["i2"]` should refer to
    // the first one it emitted, not whichever happened to be last.
    if (!claimed(incoming.id)) iocIdRemap.set(incoming.id, canonical);
  }
  // An id the delta neither kept nor dropped passes through: synthesis cites existing canonical ids.
  const remapIocRefs = (ids: string[]): string[] =>
    uniq(ids.filter((id) => iocIdRemap.has(id) || !droppedIds.has(id)).map((id) => iocIdRemap.get(id) ?? id));
  const excludedRefsFor = (ids: string[]): ExcludedIocRef[] =>
    unionExcludedRefs(
      [],
      ids.flatMap((id) => (iocIdRemap.has(id) ? [] : (droppedIds.get(id) ?? []))),
    );
  return { iocs, remapIocRefs, excludedRefsFor };
}

/** The copy mergeDelta works on: each event and its three arrays copied, so the input is never mutated. */
export function copyTimeline(events: readonly ForensicEvent[]): ForensicEvent[] {
  return events.map((e) => ({
    ...e,
    mitreTechniques: [...e.mitreTechniques],
    relatedFindingIds: [...e.relatedFindingIds],
    sourceScreenshots: [...e.sourceScreenshots],
    ...(e.canonical ? { canonical: e.canonical } : {}),
  }));
}

/**
 * Forensic timeline: dedupe by id, accumulate evidence. Mutates `forensicTimeline` (a copyTimeline
 * copy): a known id updates that event in place, a new one is appended. On a duplicate stored id the
 * LAST one is updated (the map below keeps the last).
 */
export function upsertForensicEvents(
  forensicTimeline: ForensicEvent[],
  delta: Pick<AnalysisDelta, "forensicEvents">,
  ctx: Pick<WindowContext, "sourceScreenshots" | "timestamp" | "changeSource">,
): void {
  // Index by id for O(1) dedup lookup. A linear `forensicTimeline.find(...)` per incoming event is
  // O(n²) and melts down on large deterministic imports (e.g. a full MFT/USN with DFIR_MAX_EVENTS
  // raised to hundreds of thousands → ~10¹¹ comparisons, minutes-to-hours of blocked CPU). The map is
  // kept in sync on every push so newly-added events dedup against each other too.
  const byId = new Map<string, ForensicEvent>(forensicTimeline.map((e) => [e.id, e]));
  for (const given of delta.forensicEvents ?? []) {
    const incoming = withOwnFindingNotes(given, byId.get(given.id));
    // Hard guard: a weak model may narrate the analyst operating the tool
    // ("Velociraptor Response and Monitoring session continued") as an event.
    // Never let tool-usage narration into the forensic timeline. Pass the whole event so
    // the structured-field gate (issue #67) can keep tool-worded rows that nonetheless
    // carry real evidence (a hash, asset, process, path, or MITRE technique).
    if (isAnalystWorkLog(incoming)) continue;
    // Normalize the artifact's own time to UTC (converts an explicit offset like +02:00 to "…Z";
    // leaves already-UTC / naive times untouched) so the whole timeline is one timezone.
    const ts = toUtcIso(incoming.timestamp);
    const endTs = incoming.endTimestamp !== undefined ? toUtcIso(incoming.endTimestamp) : undefined;
    const existing = byId.get(incoming.id);
    if (existing) {
      const kept = keptOnRestate(existing, incoming, ts, cleanDescription); // read before the overwrite
      // Recorded before the overwrite, which still happens (#2141): a NEW list, never a push.
      // A tagger-raised grade survives a re-import that restates the raw grade (#2182).
      const { severity, taggerRaisedFrom } = mergedSeverity(existing, incoming, ctx);
      const description = carryLaterEvidenceNote(existing.description, incoming.description); // #4048
      const restated = { description: incoming.description, severity };
      // The note is a layer, not the row's wording: history never quotes it (#4048).
      const own = withoutLaterEvidenceNote(existing);
      const revised = nextRevisions(own, restated, ctx, revisionSource(ctx, incoming));
      if (revised) Object.assign(existing, revised);
      existing.timestamp = ts || existing.timestamp;
      existing.description = description;
      existing.severity = severity;
      if (taggerRaisedFrom) existing.taggerRaisedFrom = taggerRaisedFrom;
      else delete existing.taggerRaisedFrom;
      existing.mitreTechniques = uniq([...existing.mitreTechniques, ...incoming.mitreTechniques]);
      existing.relatedFindingIds = uniq([...existing.relatedFindingIds, ...incoming.relatedFindingIds]);
      existing.sourceScreenshots = uniq([...existing.sourceScreenshots, ...ctx.sourceScreenshots]);
      if (incoming.count !== undefined) existing.count = incoming.count;
      if (endTs !== undefined) existing.endTimestamp = endTs;
      if (incoming.sha256) existing.sha256 = incoming.sha256;
      if (incoming.md5) existing.md5 = incoming.md5;
      if (incoming.path) existing.path = incoming.path;
      // A bare name never overwrites the FQDN a merged row took for it (#3202/#3245).
      if (incoming.asset && !keepsFqdn(existing.asset, incoming.asset)) existing.asset = incoming.asset;
      if (incoming.assetRecord) existing.assetRecord = incoming.assetRecord; // #1495: a re-read backfills the provenance
      if (incoming.sources?.length)
        existing.sources = uniq([...(existing.sources ?? []), ...incoming.sources]);
      if (incoming.artifactName && !isPostureRow(existing)) existing.artifactName = incoming.artifactName; // #4042
      if (incoming.sourceRecordId) existing.sourceRecordId = incoming.sourceRecordId;
      if (incoming.sourceRecords) existing.sourceRecords = incoming.sourceRecords; // #2301
      if (incoming.message) existing.message = incoming.message;
      if (incoming.veloUrl) existing.veloUrl = incoming.veloUrl;
      // Monotonic (#1651): a stamped re-read marks the row; an unstamped one never clears it.
      if (incoming.partlyReadArtifact) existing.partlyReadArtifact = incoming.partlyReadArtifact;
      if (incoming.processName) existing.processName = incoming.processName;
      if (incoming.parentName) existing.parentName = incoming.parentName;
      if (incoming.pid !== undefined) existing.pid = incoming.pid;
      if (incoming.commandLine) existing.commandLine = incoming.commandLine;
      if (incoming.fileModified) existing.fileModified = incoming.fileModified;
      if (incoming.fileIdentity) existing.fileIdentity = incoming.fileIdentity; // #2731
      if (incoming.transfer) existing.transfer = incoming.transfer; // #3235: a re-import restates, never adds
      if (incoming.viewFields) existing.viewFields = incoming.viewFields; // #4389
      if (incoming.chainSignature) existing.chainSignature = incoming.chainSignature;
      // A re-import may restate whether this source guesses its year; nothing else may clear the
      // mark, because it describes the SOURCE, not this particular merge (#739).
      if (incoming.yearInferred !== undefined) existing.yearInferred = incoming.yearInferred;
      existing.canonical = mergeCanonicalEvents(existing.canonical, incoming.canonical);
      if (incoming.action) existing.action = incoming.action;
      if (incoming.srcIp) existing.srcIp = incoming.srcIp;
      if (incoming.dstIp) existing.dstIp = incoming.dstIp;
      if (incoming.port !== undefined) existing.port = incoming.port;
      Object.assign(existing, kept);
      // Combined, not overwritten (#933 item 21): a plain "if present, overwrite" here would let a
      // re-import missing the marking silently downgrade an already-recorded restrictive one.
      {
        const combined = combineMarkings(existing.sharingMarking, incoming.sharingMarking);
        if (combined) existing.sharingMarking = combined;
      }
    } else {
      const created: ForensicEvent = {
        id: incoming.id,
        timestamp: ts,
        description: incoming.description,
        severity: incoming.severity,
        ...(incoming.taggerRaisedFrom ? { taggerRaisedFrom: incoming.taggerRaisedFrom } : {}), // #3727
        mitreTechniques: uniq(incoming.mitreTechniques),
        relatedFindingIds: uniq(incoming.relatedFindingIds),
        sourceScreenshots: uniq(ctx.sourceScreenshots),
        ...(incoming.count !== undefined ? { count: incoming.count } : {}),
        ...(endTs !== undefined ? { endTimestamp: endTs } : {}),
        ...(incoming.sha256 ? { sha256: incoming.sha256 } : {}),
        ...(incoming.md5 ? { md5: incoming.md5 } : {}),
        ...(incoming.path ? { path: incoming.path } : {}),
        ...(incoming.asset ? { asset: incoming.asset } : {}),
        ...(incoming.assetRecord ? { assetRecord: incoming.assetRecord } : {}),
        ...(incoming.sources?.length ? { sources: uniq(incoming.sources) } : {}),
        ...(incoming.artifactName ? { artifactName: incoming.artifactName } : {}),
        ...(incoming.sourceRecordId ? { sourceRecordId: incoming.sourceRecordId } : {}),
        ...(incoming.sourceRecords ? { sourceRecords: incoming.sourceRecords } : {}),
        ...(incoming.message ? { message: incoming.message } : {}),
        ...(incoming.veloUrl ? { veloUrl: incoming.veloUrl } : {}),
        ...(incoming.partlyReadArtifact ? { partlyReadArtifact: incoming.partlyReadArtifact } : {}),
        ...(incoming.processName ? { processName: incoming.processName } : {}),
        ...(incoming.parentName ? { parentName: incoming.parentName } : {}),
        ...(incoming.pid !== undefined ? { pid: incoming.pid } : {}),
        ...(incoming.commandLine ? { commandLine: incoming.commandLine } : {}),
        ...(incoming.fileModified ? { fileModified: incoming.fileModified } : {}),
        ...(incoming.fileIdentity ? { fileIdentity: incoming.fileIdentity } : {}), // #2731
        ...(incoming.transfer ? { transfer: incoming.transfer } : {}), // #3235
        ...(incoming.viewFields ? { viewFields: incoming.viewFields } : {}), // #4389
        ...(incoming.chainSignature ? { chainSignature: incoming.chainSignature } : {}),
        ...(incoming.yearInferred !== undefined ? { yearInferred: incoming.yearInferred } : {}),
        ...(incoming.canonical ? { canonical: incoming.canonical } : {}),
        ...(incoming.action ? { action: incoming.action } : {}),
        ...(incoming.srcIp ? { srcIp: incoming.srcIp } : {}),
        ...(incoming.dstIp ? { dstIp: incoming.dstIp } : {}),
        ...(incoming.port !== undefined ? { port: incoming.port } : {}),
        ...(incoming.origin ? { origin: incoming.origin } : {}),
        ...(incoming.aiExtraction ? { aiExtraction: incoming.aiExtraction } : {}), // #4064
        ...(incoming.timeBasis ? { timeBasis: incoming.timeBasis } : {}), // #2684
        ...(incoming.sharingMarking ? { sharingMarking: incoming.sharingMarking } : {}),
      };
      forensicTimeline.push(created);
      byId.set(incoming.id, created);
    }
  }
}

/** Fold correlated events and sort by event time; every folded-away id maps to its survivor. */
export function correlateAndSort(
  events: readonly ForensicEvent[],
  ctx: Pick<WindowContext, "distinctBareHosts"> = {},
): {
  events: ForensicEvent[];
  absorbedInto: Map<string, string>;
} {
  const opts = ctx.distinctBareHosts?.size ? { distinctBareHosts: ctx.distinctBareHosts } : {};
  const { events: folded, absorbedInto } = correlateWithTransfers(events, opts);
  return { events: folded.sort(byEventTime), absorbedInto };
}

/**
 * A model may update a deterministic finding by id, but it may not MINT one (#787); and a decorated
 * event citation resolves to the event it names (#1693). The first step of every merge.
 */
export function prepareIncoming(
  state: Pick<InvestigationState, "findings" | "forensicTimeline">,
  incoming: AnalysisDelta,
  ctx: WindowContext,
): AnalysisDelta {
  // A model may update a deterministic finding by id, but it may not MINT one (#787).
  const renamed = renameForgedFindingIds(
    incoming,
    ctx.knownFindingIds ?? new Set(state.findings.map((f) => f.id)),
  );
  // A decorated event citation (`e_cld-e1`) resolves to the event it names (#1693) — the import and
  // MCP-agent paths meet here. Known = what this merge will hold: the case's events plus the incoming
  // ones that pass the same work-log guard as below. Skipped when nothing cites an event, which is
  // every deterministic importer.
  return citesEvents(renamed)
    ? resolveCitedEventIds(
        renamed,
        ctx.knownEventIds ??
          new Set([
            ...state.forensicTimeline.map((e) => e.id),
            ...(renamed.forensicEvents ?? []).filter((e) => !isAnalystWorkLog(e)).map((e) => e.id),
          ]),
      )
    : renamed;
}

export function mergeDelta(
  state: InvestigationState,
  incoming: AnalysisDelta,
  ctx: WindowContext,
): InvestigationState {
  const delta = prepareIncoming(state, incoming, ctx);
  // IOCs first — we need the id remap before processing findings so their
  // relatedIocs cross-references (e.g. the model's "i1") can be rewritten to
  // our canonical ids ("i001", "i002", ...).
  const { iocs, remapIocRefs, excludedRefsFor } = mergeIocs(state.iocs, delta, ctx, state.iocExcludeRules);
  // Forensic timeline: dedupe by id, accumulate evidence, run the deterministic correlation chain,
  // fold correlated events and keep sorted by real time (stateMergeEvents.ts).
  const lifted = liftRaises(state.forensicTimeline); // #4029: merge own grades, not label raises
  const forensicTimeline = copyTimeline(lifted.events);
  upsertForensicEvents(forensicTimeline, delta, ctx);
  const chained = runTimelineChain(
    forensicTimeline,
    iocs,
    ctx.timestamp,
    undefined,
    true,
    ctx.distinctBareHosts,
  );
  const { events, absorbedInto } = correlateAndSort(chained, ctx);
  return assembleMerge(state, delta, ctx, {
    iocs,
    remapIocRefs,
    excludedRefsFor,
    forensicTimeline: relayRaises(events, lifted.marks, absorbedInto),
    absorbedInto,
  });
}

/** The lowercased value mergeIocs matches an incoming IOC on; null when it drops the IOC (#1874). */
export const iocMatchKey = (ioc: AnalysisDelta["iocs"][number]): string | null =>
  repairIocValue(ioc)?.value.toLowerCase() ?? null;

/** What the IOC and forensic stages produced, for assembleMerge (the forensic rows sorted). */
export interface MergedParts {
  iocs: IOC[];
  remapIocRefs: (ids: string[]) => string[];
  excludedRefsFor?: (ids: string[]) => ExcludedIocRef[];
  forensicTimeline: ForensicEvent[];
  absorbedInto: ReadonlyMap<string, string>;
}

/**
 * Everything after the IOC and forensic stages: findings, techniques, threads, the analysis-timeline
 * note, the lab-intel registry and its annotations, the host ledger, the holistic fields, and the
 * absorbed-id remap. Exported for the incremental merge (#1874), which assembles the same state
 * around the rows it fetched.
 */
export function assembleMerge(
  state: InvestigationState,
  delta: AnalysisDelta,
  ctx: WindowContext,
  parts: MergedParts,
): InvestigationState {
  const { iocs, remapIocRefs, absorbedInto } = parts;
  const excludedRefsFor = parts.excludedRefsFor ?? ((): ExcludedIocRef[] => []);
  const correlatedOnly = parts.forensicTimeline;
  const findings: Finding[] = state.findings.map((f) => ({ ...f }));
  const reviewed: string[] = []; // findings the delta re-graded that carried a Watson verdict mark

  for (const incoming of delta.findings) {
    const existing = findings.find((f) => f.id === incoming.id);
    if (existing) {
      existing.severity = incoming.severity;
      if (incoming.confidence !== undefined) existing.confidence = Math.round(incoming.confidence);
      if (incoming.confidenceReason !== undefined) existing.confidenceReason = incoming.confidenceReason;
      // A rule's reason describes the rule's text, which this update replaces (#3227): left behind, it
      // would let the report call the model's rewrite rule-based.
      else if (
        isRuleFindingReason(existing.confidenceReason) &&
        (incoming.title !== existing.title || incoming.description !== existing.description)
      )
        delete existing.confidenceReason;
      existing.title = incoming.title;
      existing.description = incoming.description;
      existing.status = incoming.status;
      if (existing.watsonReview) reviewed.push(existing.id); // the verdict is applied again below (#2682)
      delete existing.watsonReview;
      existing.relatedIocs = uniq([...existing.relatedIocs, ...remapIocRefs(incoming.relatedIocs)]);
      const excluded = excludedRefsFor(incoming.relatedIocs);
      if (excluded.length) existing.excludedIocRefs = unionExcludedRefs(existing.excludedIocRefs, excluded);
      existing.mitreTechniques = uniq([...existing.mitreTechniques, ...incoming.mitreTechniques]);
      if (incoming.relatedEventIds !== undefined) {
        existing.relatedEventIds = uniq([...(existing.relatedEventIds ?? []), ...incoming.relatedEventIds]);
      }
      existing.sourceScreenshots = uniq([...existing.sourceScreenshots, ...ctx.sourceScreenshots]);
      existing.lastUpdated = ctx.timestamp;
    } else {
      const excluded = excludedRefsFor(incoming.relatedIocs);
      findings.push({
        id: incoming.id,
        severity: incoming.severity,
        ...(incoming.confidence !== undefined ? { confidence: Math.round(incoming.confidence) } : {}),
        ...(incoming.confidenceReason !== undefined ? { confidenceReason: incoming.confidenceReason } : {}),
        title: incoming.title,
        description: incoming.description,
        relatedIocs: remapIocRefs(incoming.relatedIocs),
        ...(excluded.length ? { excludedIocRefs: excluded } : {}),
        mitreTechniques: uniq(incoming.mitreTechniques),
        ...(incoming.relatedEventIds !== undefined
          ? { relatedEventIds: uniq(incoming.relatedEventIds) }
          : {}),
        sourceScreenshots: uniq(ctx.sourceScreenshots),
        firstSeen: ctx.timestamp,
        lastUpdated: ctx.timestamp,
        status: incoming.status,
      });
    }
  }

  const mitreTechniques: Technique[] = state.mitreTechniques.map((t) => ({
    ...t,
    findingIds: [...t.findingIds],
  }));
  for (const incoming of delta.mitreTechniques) {
    const existing = mitreTechniques.find((t) => t.id === incoming.id);
    const findingIds = delta.findings.filter((f) => f.mitreTechniques.includes(incoming.id)).map((f) => f.id);
    if (existing) {
      existing.findingIds = uniq([...existing.findingIds, ...findingIds]);
    } else {
      mitreTechniques.push({ id: incoming.id, name: incoming.name, findingIds: uniq(findingIds) });
    }
  }

  const openThreads = state.openThreads.map((t) => ({ ...t }));
  for (const t of delta.threadsOpened) {
    if (!openThreads.some((x) => x.id === t.id)) {
      openThreads.push({
        id: t.id,
        description: t.description,
        status: "open",
        openedAt: ctx.timestamp,
        closedAt: null,
      });
    }
  }
  for (const closedId of delta.threadsClosed) {
    const t = openThreads.find((x) => x.id === closedId);
    if (t && t.status === "open") {
      t.status = "closed";
      t.closedAt = ctx.timestamp;
    }
  }

  const timeline = [...state.timeline];
  if (delta.timelineNote.trim().length > 0) {
    timeline.push({
      timestamp: ctx.timestamp,
      windowSequence: ctx.windowSequence,
      description: delta.timelineNote,
      sourceScreenshots: uniq(ctx.sourceScreenshots),
    });
  }
  // Attach each sample's sandbox detonations to the incident events that carry its hash (#932
  // item 5). AFTER correlation, on the registry this merge will persist, so a sighting arriving in
  // this delta and a report imported last week annotate the same way regardless of order. Derived
  // data: cleared and recomputed here every time. A lab row never gets one (it never gets here).
  const labIntel = upsertLabIntel(state.labIntel, delta.labIntel ?? []);
  // The case's rename ledger and collector identities only grow (#1495): keyed unions, like labIntel.
  const hostRenames = mergeHostRenameRecords(state.hostRenames, delta.hostRenames);
  const principalNames = mergePrincipalNames(state.principalNames, delta.principalNames); // #2490, same rule
  const namedLocations = mergeNamedLocations(state.namedLocations, delta.namedLocations); // #4011
  const collectorHostnames = uniqCaseless([
    ...(state.collectorHostnames ?? []),
    ...(delta.collectorHostnames ?? []),
  ]);
  const correlated = annotateSightingsWithLabIntel({
    ...state,
    forensicTimeline: correlatedOnly,
    labIntel,
  }).forensicTimeline;

  // NOTE: the techniques the deterministic importers carry on their EVENTS are deliberately not
  // collected here (#893). #878 unioned them into this aggregate, which made the MITRE panel and
  // the report correct at the moment of the merge and wrong forever after: the aggregate is
  // persisted, while scope and the false-positive filter drop events at PROJECTION rather than from
  // state — so a technique whose only event the analyst later dismissed had no way back out.
  //
  // Deriving it at projection instead, from the events that survive those filters, is what
  // eventTechniques.ts does. Nothing is stored, so nothing can go stale, and the panel and the
  // report agree with the timeline beside them by construction.
  //
  // What IS collected here is what a model asserted at the delta's top level — a conclusion about
  // the case rather than a restatement of an event tag. That is a claim the case should keep.

  // Replaced wholesale when a delta provides them (per-window deltas omit them), Watson's kept.
  const keyQuestions =
    delta.keyQuestions !== undefined
      ? mergeKeyQuestions(state.keyQuestions, delta.keyQuestions, cleanCollect)
      : state.keyQuestions;

  // Next steps are likewise a holistic recommendation — replaced wholesale by
  // synthesis, preserved when a per-window delta omits them.
  const nextSteps =
    delta.nextSteps !== undefined
      ? delta.nextSteps.map((s) => ({
          id: s.id,
          priority: s.priority,
          action: s.action,
          rationale: s.rationale,
          pointer: s.pointer,
          ...(cleanCollect(s.collect) ? { collect: cleanCollect(s.collect) } : {}),
          ...(s.relatedFindingIds?.length ? { relatedFindingIds: s.relatedFindingIds } : {}),
        }))
      : state.nextSteps;

  // Uncertainty ledger (#73) is a holistic reassessment — replaced wholesale when synthesis provides
  // it, preserved when a per-window delta omits it (same posture as keyQuestions / nextSteps).
  const uncertainties =
    delta.uncertainties !== undefined ? sanitizeUncertainties(delta.uncertainties) : state.uncertainties;

  const merged: InvestigationState = {
    caseId: state.caseId,
    findings,
    iocs,
    openThreads,
    timeline,
    forensicTimeline: correlated,
    mitreTechniques,
    keyQuestions,
    nextSteps,
    uncertainties,
    lastSummary: delta.summary.trim().length > 0 ? delta.summary : state.lastSummary,
    // A section the analyst edited keeps their text; the AI's different text waits beside it (#3215).
    ...mergeAnalystText(state, {
      attackerPath: delta.attackerPath,
      narrativeTimeline: delta.narrativeTimeline,
    }),
    iocExcludeRules: state.iocExcludeRules,
    // Union by (sha256, source, runId). Named here on purpose: this literal is what a reducer keeps,
    // and a field it does not name is gone after the first merge (#932 item 5).
    labIntel,
    // Named here for the same reason as labIntel (#1495); empty lists stay absent so old state files
    // round-trip unchanged.
    ...(hostRenames.length ? { hostRenames } : {}),
    ...(collectorHostnames.length ? { collectorHostnames } : {}),
    ...(principalNames.length ? { principalNames } : {}),
    ...(namedLocations.length ? { namedLocations } : {}),
    // Analyst decisions on the intel retirement review (#1024): kept across every merge, keyed by
    // finding id, newest wins — a field this literal does not name is gone after the first merge.
    intelRetirementDecisions: state.intelRetirementDecisions ?? [],
    // The correlation lineage (#1715) only grows; the remap below adds this merge's folds to it.
    ...(state.eventAliases ? { eventAliases: state.eventAliases } : {}),
    // The analyst's technique removals (#1742): a decision, not evidence — every merge keeps it.
    ...(state.rejectedTechniques?.length ? { rejectedTechniques: state.rejectedTechniques } : {}),
    ...(state.watsonFindingVerdicts?.length ? { watsonFindingVerdicts: state.watsonFindingVerdicts } : {}), // #2682
    updatedAt: ctx.timestamp,
  };
  // Every citation of an event correlation folded away follows it to the survivor (#1714); Watson's kept.
  const kept = applyWatsonVerdicts(keepWatsonItems(merged, watsonItemsOf(state)), reviewed);
  return remapAbsorbedEventIds(kept, absorbedInto);
}

function uniqCaseless(names: readonly string[]): string[] {
  const out = new Map<string, string>();
  for (const n of names) if (n.trim() && !out.has(n.toLowerCase())) out.set(n.toLowerCase(), n);
  return [...out.values()];
}
