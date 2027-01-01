import { unionLabelAddresses } from "./canonicalLabelAddresses.js";
import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";
import {
  annotateCollectorDeployment,
  loadCollectorInfrastructure,
  type CollectorInfrastructure,
} from "./collectorDeployment.js";
import { annotateBenignOsActivity } from "./benignOsActivity.js";
import { annotateSettingRead } from "./powershellSettingRead.js";
import { annotateBidiMasquerade } from "./bidiMasquerade.js";
import { combineMarkings } from "./tlp.js";
import { carryNoteMark, neutraliseRowNotes } from "./derivedNote.js";
import { mergeFileIdentity } from "./fileIdentity.js";
import { foldTransfer } from "./transferVolume.js";
import { currentImportPreGrader } from "./importPreGradeScope.js";
import {
  collectingBelowFloor,
  collectOverCap,
  collectingOverCap,
  keepAndCollect,
} from "./importOverCapScope.js";
import { earliestTime, latestTime } from "./timeOrder.js";

/**
 * The aggregation half of the shared import path: collapse mapped rows into counted events, apply
 * the severity floor, sort, and cap. Lifted out of siemImport.ts, which is one of the ledgered
 * oversized files (#385) — the mapping half and the counting half are separate concerns that only
 * ever met because they grew in the same file.
 *
 * The types stay in siemImport.ts and are imported here TYPE-ONLY, so nothing is imported back at
 * runtime and the two modules do not form a cycle. siemImport re-exports everything below, so every
 * existing importer keeps its unchanged import site.
 */

// Safety cap on emitted events, shared by every importer. Overridable via DFIR_MAX_EVENTS
// (must be a positive integer to take effect; unset/invalid/non-positive values keep the
// default so a typo or DFIR_MAX_EVENTS=0 can't silently reintroduce the cap analysts meant to lift).
const DEFAULT_MAX_EVENTS = 2000;
export function maxEventsDefault(): number {
  const n = Number(process.env.DFIR_MAX_EVENTS);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : DEFAULT_MAX_EVENTS;
}

// How far each event is, in time, from the nearest High or Critical event of the same list. With no
// dated one there is nothing to be near, so every distance is 0 and the older tie-breaks decide. An
// undated event is -1, ahead of every distance: an importer's own summary row (an overflow count, a
// skipped-file note) carries no time and must survive the cut. `alertTimes` names when a counted row
// WAS High, since its own start may be an earlier, harmless repeat.
function distanceToAlerts(
  events: readonly SiemEvent[],
  alertTimes?: ReadonlyMap<SiemEvent, readonly string[]>,
): (e: SiemEvent) => number {
  const alerts = events
    .filter((e) => SEVERITY_RANK[e.severity] <= SEVERITY_RANK.High)
    .flatMap((e) => alertTimes?.get(e) ?? [e.timestamp])
    .map((t) => Date.parse(t))
    .filter(Number.isFinite)
    .sort((a, b) => a - b);
  if (!alerts.length) return () => 0;
  const distance = new Map<SiemEvent, number>();
  for (const e of events) {
    const at = Date.parse(e.timestamp);
    if (!Number.isFinite(at)) {
      distance.set(e, -1);
      continue;
    }
    let lo = 0;
    let hi = alerts.length; // → the first alert at or after this event
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (alerts[mid] < at) lo = mid + 1;
      else hi = mid;
    }
    const after = lo < alerts.length ? alerts[lo] - at : Infinity;
    const before = lo > 0 ? at - alerts[lo - 1] : Infinity;
    distance.set(e, Math.min(after, before));
  }
  return (e) => distance.get(e) ?? 0;
}

// Which rows survive a cap: most severe, then noisiest, then nearest in time to the list's own High
// and Critical rows (Info: newest-dated instead, #1995), else earliest. Nearness, because "earliest"
// kept a long export's quiet first days and cut everything around an attack at its end. Shared by the
// aggregator and capEvents so both cut identically.
function keepComparator(
  events: readonly SiemEvent[],
  ordinal: (e: SiemEvent) => number,
  alertTimes?: ReadonlyMap<SiemEvent, readonly string[]>,
): (a: SiemEvent, b: SiemEvent) => number {
  const distance = distanceToAlerts(events, alertTimes);
  return (a, b) =>
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    (b.count ?? 1) - (a.count ?? 1) ||
    (a.severity === "Info" ? 0 : distance(a) - distance(b)) ||
    (a.severity === "Info" && a.timestamp && b.timestamp
      ? b.timestamp.localeCompare(a.timestamp)
      : (a.timestamp || "~").localeCompare(b.timestamp || "~")) ||
    ordinal(a) - ordinal(b);
}

/**
 * Re-cap an already-merged event list (an importer that joins several sub-parser results, each
 * capped alone) to `max` using the aggregator's keep rule, so a severe row in a later part survives
 * over Info rows from an earlier one. Returns the survivors in their ORIGINAL order; a list within
 * the cap is returned as-is. Pure.
 */
export function capEvents(events: SiemEvent[], max: number): SiemEvent[] {
  if (events.length <= max) return events;
  const at = new Map(events.map((e, i) => [e, i] as const));
  const keep = new Set([...events].sort(keepComparator(events, (e) => at.get(e)!)).slice(0, max));
  return events.filter((e) => keep.has(e));
}

/** capEvents over an import's own rows: what it cuts is collected when the import keeps every row (#4384). */
export function capSourceEvents(events: SiemEvent[], max: number): SiemEvent[] {
  return keepAndCollect(events, capEvents(events, max));
}

// ───────────────────────────── aggregation (shared) ─────────────────────────────

// Incremental accumulator behind aggregateEvents — collapse mapped events by aggKey into counted
// rows, apply the severity floor, then sort + cap on finish(). Exposed as an accumulator (not just
// the one-shot function) so a STREAMING caller (e.g. the Plaso file importer reading a 555 MB
// super-timeline line-by-line) can feed events one at a time without ever materializing the full
// mapped[] array — memory stays bounded by the distinct-key set, not the row count. Stateful.
export interface EventAggregator {
  /**
   * `ordinal` is the row's position in its source (default: the order rows arrive). A group sorts by
   * its lowest one when severity, count and time tie — so a builder that adds some rows late (the
   * Windows-event builder's held rows, #1621/#1636) still keeps the source order at the cap.
   */
  add(m: MappedEvent, ordinal?: number): void;
  finish(): { events: SiemEvent[]; groups: number };
}

// Copies the fields that identify and describe ONE underlying row — description, severity, and
// every "which specific thing is this" field — onto `target`. Deliberately excludes the group-level
// accumulator fields (id, timestamp/endTimestamp, count, aggKey, mitreTechniques, sources), which
// the caller manages separately across a merge. A field absent on `m` is cleared, not left over
// from whichever row `target` previously described — a stale path/hash from a DIFFERENT row would
// misattribute it to the row actually being shown.
function applyEventIdentity(target: SiemEvent, m: MappedEvent): void {
  target.description = m.description;
  target.severity = m.severity;
  // With severity, set-or-clear: the grade the import-time pre-grade raised the shown row from (#3727).
  if (m.taggerRaisedFrom) target.taggerRaisedFrom = m.taggerRaisedFrom;
  else delete target.taggerRaisedFrom;
  if (m.canonical) target.canonical = m.canonical;
  else delete target.canonical;
  if (m.sha256) target.sha256 = m.sha256;
  else delete target.sha256;
  if (m.md5) target.md5 = m.md5;
  else delete target.md5;
  if (m.fileIdentity)
    target.fileIdentity = m.fileIdentity; // #2731: the Amcache SHA1 + size, Autoruns signer
  else delete target.fileIdentity;
  if (m.path) target.path = m.path;
  else delete target.path;
  // Set-or-clear like the rest: a stale modification time from a DIFFERENT row would be compared
  // against another artifact's record and reported as a discrepancy between two unrelated files.
  if (m.fileModified) target.fileModified = m.fileModified;
  else delete target.fileModified;
  if (m.asset) target.asset = m.asset;
  else delete target.asset;
  if (m.assetRecord) target.assetRecord = m.assetRecord;
  else delete target.assetRecord;
  if (m.processName) target.processName = m.processName;
  else delete target.processName;
  if (m.parentName) target.parentName = m.parentName;
  else delete target.parentName;
  if (m.pid !== undefined) target.pid = m.pid;
  else delete target.pid;
  if (m.commandLine) target.commandLine = m.commandLine;
  else delete target.commandLine;
  if (m.srcIp) target.srcIp = m.srcIp;
  else delete target.srcIp;
  if (m.dstIp) target.dstIp = m.dstIp;
  else delete target.dstIp;
  if (m.port) target.port = m.port;
  else delete target.port;
  if (m.artifactName) target.artifactName = m.artifactName;
  else delete target.artifactName;
  if (m.message) target.message = m.message;
  else delete target.message;
  if (m.sourceRecordId) target.sourceRecordId = m.sourceRecordId;
  else delete target.sourceRecordId;
  if (m.viewFields)
    target.viewFields = m.viewFields; // #4389: they describe the shown row
  else delete target.viewFields;
}

// Provenance through aggregation (#2301). An importer that knows each row's cloud record identity
// (MappedEvent.recordRefs) passes this: every kept row is reported to `onMember` under its group's
// key, so the importer can write the group → record relation to disk (cloudRecordStore.ts), and
// each group's event carries only a bounded sample of references plus a count (`sourceRecords`).
// Nothing grows per row here: memory stays bounded by the group count, as the accumulator promises.
export interface AggregateProvenance {
  groupOf(key: string): string; // the persistent key of one aggregated group
  onMember(group: string, ref: string, locator?: string, payloadHash?: string): void;
}

export interface AggregateOptions {
  /** The caller's keys are counted against a row budget and may fold machines on purpose: use them as they are. */
  finalKeys?: boolean;
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  provenance?: AggregateProvenance;
  /**
   * false: skip the import-time pre-grade (#3727) for this aggregator — the caller grades its finished
   * groups itself before its own cut (Azure traffic analytics, #3753). Default true.
   */
  preGrade?: boolean;
  /**
   * true: rows this cap cuts are source rows even though the cap is under the import row limit (what is
   * left of a shared budget), so an import that keeps every row collects them (#4384). By default only a
   * cap of at least the import row limit is one; a smaller one bounds derived summary rows.
   */
  sourceCap?: boolean;
}

// How many record references one event carries inline; the relation holds the rest.
export const SOURCE_REFS_MAX = 10;

// Folds one row's record identity into its group's sourceRecords (sticky flags, bounded refs).
function noteMember(e: SiemEvent, key: string, m: MappedEvent, provenance?: AggregateProvenance): void {
  const refs = m.recordRefs ?? [];
  if (!provenance || !refs.length) return;
  const prev = e.sourceRecords ?? { group: provenance.groupOf(key), count: 0, refs: [] };
  e.sourceRecords = {
    ...prev,
    count: prev.count + refs.length,
    refs: [...prev.refs, ...refs].slice(0, Math.max(SOURCE_REFS_MAX, prev.refs.length)),
    ...(m.recordConflict || prev.conflict ? { conflict: true } : {}),
    ...(m.recordHashIdentified || prev.hashIdentified ? { hashIdentified: true } : {}),
  };
  const locator = m.canonical?.evidence.rawRecords[0]?.locator;
  refs.forEach((ref, i) =>
    provenance.onMember(
      e.sourceRecords!.group,
      ref,
      refs.length === 1 ? locator : undefined,
      m.recordHashes?.[i],
    ),
  );
}

/**
 * The row as the aggregator grades it, in place — every step idempotent, so a row prepared early (a
 * summary builder choosing its kept rows by their pre-grade, #3752) is unchanged when it arrives here.
 */
export function prepareAggregatedRow(
  row: MappedEvent,
  collector: CollectorInfrastructure = loadCollectorInfrastructure(),
): void {
  // FIRST, before any annotator below appends a note: a name holding note syntax is importer
  // text, never a product note (#2574). A row noted before aggregation was neutralised then.
  neutraliseRowNotes(row);
  // Every importer ends here, so this is the one seam where the collector's own deployment
  // (download from the configured server, msiexec install, the MSI's creation-time change) is
  // recognised for every source at once. Before the floor, so a demoted row is floored as Info.
  annotateCollectorDeployment(row, collector);
  annotateBenignOsActivity(row); // ordinary Windows behaviour with a grader-visible shape (#1593)
  annotateSettingRead(row); // a security setting PowerShell only read, which a tag rule would raise
  annotateBidiMasquerade(row); // a bidi control in a file/process name: T1036.002, escaped text (#2027)
}

const NAME_CHAR = /[\p{L}\p{N}_.-]/u;

/** Whether `key` holds `name` as a whole word: `web` is not named by `webshell`. */
function namesWhole(key: string, name: string): boolean {
  for (let i = key.indexOf(name); i >= 0; i = key.indexOf(name, i + 1))
    if (!NAME_CHAR.test(key[i - 1] ?? "") && !NAME_CHAR.test(key[i + name.length] ?? "")) return true;
  return false;
}

/**
 * The key a row is grouped under: its importer's own key, and always the whole machine name.
 *
 * Importers build aggKey by hand and left the machine out, or cut it off with a length cap, one after
 * another; each time two machines became one row that named only the first. So the rule is kept here. A
 * key that already holds the name is returned as it is, which keeps the record groups stored in a case.
 * A row whose asset is only a label on it (the sensor that watched a flow) says so with keyedWithoutAsset.
 */
export function groupKeyOf(row: Pick<MappedEvent, "aggKey" | "asset" | "keyedWithoutAsset">): string {
  if (row.keyedWithoutAsset) return row.aggKey;
  const machine = row.asset?.trim().toLowerCase();
  if (!machine || namesWhole(row.aggKey.toLowerCase(), machine)) return row.aggKey;
  return `${machine}|${row.aggKey}`;
}

export function createEventAggregator(opts: AggregateOptions = {}): EventAggregator {
  const aggregate = opts.aggregate ?? true;
  const maxEvents = opts.maxEvents ?? maxEventsDefault();
  const floorRank = opts.minSeverity ? SEVERITY_RANK[opts.minSeverity] : Infinity;

  const byKey = new Map<string, SiemEvent>();
  const order: string[] = [];
  const firstOrdinal = new Map<SiemEvent, number>();
  // When each High or Critical group was High: its first and last such time (distanceToAlerts).
  const alertTimes = new Map<SiemEvent, [string, string]>();
  const noteAlertTime = (e: SiemEvent, m: MappedEvent): void => {
    if (!m.timestamp || SEVERITY_RANK[m.severity] > SEVERITY_RANK.High) return;
    const [first, last] = alertTimes.get(e) ?? [m.timestamp, m.timestamp];
    alertTimes.set(e, [earliestTime([first, m.timestamp])!, latestTime([last, m.timestamp])!]);
  };
  let arrivals = 0;
  // The case's own DFIR infrastructure, read once per aggregator (collectorDeployment.ts, #1460).
  const collector = loadCollectorInfrastructure();
  // The import's pre-grader, when an import entry point opened one (importPreGradeScope.ts, #3727).
  const preGrader = opts.preGrade === false ? undefined : currentImportPreGrader();
  // #4384: cut rows are collected for the super-timeline instead of dropped, when this import does that.
  const collects = collectingOverCap() && (opts.sourceCap === true || maxEvents >= maxEventsDefault());
  const below =
    collects && opts.minSeverity && collectingBelowFloor()
      ? createEventAggregator({ aggregate, maxEvents: Infinity, preGrade: false })
      : undefined;

  return {
    add(row: MappedEvent, ordinal: number = arrivals): void {
      arrivals++;
      prepareAggregatedRow(row, collector);
      // The tagger's severity rules, AFTER the annotators (a collector row is held at its grade) and
      // BEFORE the floor and the cap, so neither cuts a row a rule would raise (#3727, CLAUDE.md §7).
      const m = preGrader ? preGrader.gradeOne(row) : row;
      if (SEVERITY_RANK[m.severity] > floorRank) {
        below?.add(m); // below the severity floor
        return;
      }
      const key = aggregate ? (opts.finalKeys ? m.aggKey : groupKeyOf(m)) : `${order.length}`; // no-agg ⇒ unique key per row
      const existing = byKey.get(key);
      if (existing) {
        existing.count = (existing.count ?? 1) + 1;
        noteAlertTime(existing, m);
        if (ordinal < firstOrdinal.get(existing)!) firstOrdinal.set(existing, ordinal);
        // STICKY, unlike every identity field below: a collapsed group whose rows disagree about
        // whether the year was recorded is ambiguous as a whole, so one year-less row makes the
        // group clamp-eligible and no later row can clear it. Deliberately NOT in
        // applyEventIdentity, which clears a field the incoming row lacks (#739).
        if (m.yearInferred) existing.yearInferred = true;
        // Sticky for the same reason (#1651): a group holding one partly read row is not a full read.
        if (m.partlyReadArtifact) existing.partlyReadArtifact ??= m.partlyReadArtifact;
        const t = m.timestamp;
        if (t) {
          // Seed the end from the group's first time BEFORE the start can move (#2502): a group
          // created from its newest row (newest-first exports) otherwise lost that time as its end.
          if (!existing.endTimestamp && existing.timestamp) existing.endTimestamp = existing.timestamp;
          existing.timestamp = earliestTime([existing.timestamp, t])!;
          existing.endTimestamp = latestTime([existing.endTimestamp, t]);
        }
        for (const mt of m.mitre)
          if (!existing.mitreTechniques.includes(mt)) existing.mitreTechniques.push(mt);
        if (m.sources)
          for (const s of m.sources) {
            existing.sources ??= [];
            if (!existing.sources.includes(s)) existing.sources.push(s);
          }
        // Every collapsed row's address counts, whichever row the text shows (#4029).
        if (m.labelAddresses)
          existing.labelAddresses = unionLabelAddresses(existing.labelAddresses ?? [], m.labelAddresses);
        // Combined unconditionally, unlike the severity-gated identity fields below (#933 item
        // 21): a marking is a fact about the underlying intelligence, not "whichever row is
        // currently shown" — every incoming row's own marking must be folded in, including a
        // LESS severe one, or a stricter marking on a less-severe row would be silently dropped.
        {
          const combined = combineMarkings(existing.sharingMarking, m.sharingMarking);
          if (combined) existing.sharingMarking = combined;
        }
        // Two rows can share an aggKey while differing meaningfully in risk (e.g. the same
        // PersistenceSniper startup-item name across two user SIDs, one signed and ordinary, one
        // an unsigned LOLBin — the digit-stripped key folds them together). worst()-ing only the
        // severity NUMBER left description/path/hashes pinned to whichever row was seen first, so
        // an analyst could see "High" attached to text that describes the benign twin, with
        // nothing in the row explaining the grade. When the incoming row is STRICTLY more severe,
        // promote the whole displayed record to it — never just the number.
        const fileIdentity = mergeFileIdentity(existing.fileIdentity, m.fileIdentity); // #2731
        if (SEVERITY_RANK[m.severity] < SEVERITY_RANK[existing.severity]) {
          applyEventIdentity(existing, m);
          carryNoteMark(m, existing);
        }
        if (fileIdentity) existing.fileIdentity = fileIdentity;
        else delete existing.fileIdentity;
        // Every collapsed row is its own record, so its bytes ADD — whichever row the text shows (#3235).
        const transfer = foldTransfer(existing.transfer, m.transfer);
        if (transfer) existing.transfer = transfer;
        // `count` records repeats; retaining one instance's identity avoids unbounded provenance arrays.
        noteMember(existing, key, m, opts.provenance);
      } else {
        const e: SiemEvent = {
          id: "",
          timestamp: m.timestamp,
          description: "",
          severity: "Info",
          mitreTechniques: [...m.mitre],
          count: 1,
          aggKey: m.aggKey,
          ...(m.sources?.length ? { sources: [...m.sources] } : {}),
          ...(m.fileModified ? { fileModified: m.fileModified } : {}),
          ...(m.yearInferred ? { yearInferred: true } : {}),
          ...(m.partlyReadArtifact ? { partlyReadArtifact: m.partlyReadArtifact } : {}),
          ...(m.sharingMarking ? { sharingMarking: m.sharingMarking } : {}),
          // Sandbox rows must stay recognisable as lab evidence through aggregation — the origin is
          // what keeps them out of host correlation. Rows sharing a key share an origin by construction.
          ...(m.origin ? { origin: m.origin } : {}),
          ...(m.labelAddresses ? { labelAddresses: m.labelAddresses } : {}),
          ...(m.transfer ? { transfer: m.transfer } : {}), // #3235, folded per row above
        };
        applyEventIdentity(e, m);
        carryNoteMark(m, e); // a second aggregation must not rewrite this row's own notes
        noteMember(e, key, m, opts.provenance);
        firstOrdinal.set(e, ordinal);
        noteAlertTime(e, m);
        byKey.set(key, e);
        order.push(key);
      }
    },
    finish(): { events: SiemEvent[]; groups: number } {
      // Drop the synthetic count:1 marker on un-aggregated singletons for a cleaner timeline.
      const events = order.map((k) => byKey.get(k)!);
      for (const e of events) if (e.count === 1) delete e.count;
      // A group that collapsed several rows no longer stands for ONE log record, so the record
      // identity carried over from whichever row set the group's identity would be a lie — and
      // cross-parser correlation keys on it (#688). Only a singleton keeps it.
      for (const e of events) if ((e.count ?? 1) > 1) delete e.sourceRecordId;
      const groups = events.length;
      if (below) collectOverCap(below.finish().events);

      // Most-severe first, then noisiest, then earliest — then cap.
      const byOrder = (a: SiemEvent, b: SiemEvent): number =>
        SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
        (b.count ?? 1) - (a.count ?? 1) ||
        (a.timestamp || "~").localeCompare(b.timestamp || "~") ||
        firstOrdinal.get(a)! - firstOrdinal.get(b)!;
      if (events.length <= maxEvents) return { events: events.sort(byOrder), groups };

      // Over the cap: WHICH rows survive prefers those near a High row, and the newest DATED Info rows, so an all-Info import
      // keeps the incident window, not the oldest rows (#1995). An undated row keeps its old place:
      // the importers' own summary rows (an overflow count, a skipped-file note) carry no time and
      // must survive the cut. The kept rows are still returned in the order above.
      const byKeep = keepComparator(events, (e) => firstOrdinal.get(e)!, alertTimes);
      events.sort(byKeep);
      if (collects) collectOverCap(events.slice(maxEvents));
      return { events: events.slice(0, maxEvents).sort(byOrder), groups };
    },
  };
}

// Collapse mapped events by their aggKey into counted rows, apply the severity floor,
// sort (most-severe → noisiest → earliest) and cap. Shared by the SIEM and Chainsaw/EVTX
// importers so both aggregate, sort, and cap identically. Returns the capped rows plus the
// group count BEFORE the cap (so callers can report "N over the cap"). Pure.
export function aggregateEvents(
  mapped: Iterable<MappedEvent>,
  opts: AggregateOptions = {},
): { events: SiemEvent[]; groups: number } {
  const agg = createEventAggregator(opts);
  for (const m of mapped) agg.add(m);
  return agg.finish();
}
