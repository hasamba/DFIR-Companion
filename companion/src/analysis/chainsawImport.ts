// Deterministic importer for Chainsaw (WithSecure) hunt output and raw EVTX-as-JSON.
// The third JSON ingest path besides THOR and the generic SIEM/EDR import, and the most
// useful one for Windows IR: it carries the *artifact's own* Windows event PLUS, for
// Chainsaw, the Sigma/built-in rule verdict that matched it.
//
// Three related inputs are handled, auto-detected per record:
//
//   1. CHAINSAW HUNT JSON (`chainsaw hunt -r rules/ --json|--jsonl evtx/`) — an array (or
//      NDJSON) of detections. Each detection embeds the raw EVTX event(s) it fired on
//      (`document.data.Event` / `documents[].data.Event`) and the rule that matched
//      (`rule.name`/`name`, `rule.level`/`level`, `rule.tags`/`tags` with `attack.tXXXX`
//      MITRE tags). The Sigma LEVEL is a real maliciousness verdict (unlike a bare Windows
//      log), so it drives severity; the rule name leads the description and the attack tags
//      become MITRE techniques — on top of the structured IOC/asset/process extraction.
//   2. RAW EVTX JSON (`evtx_dump -o json|jsonl`) — an array (or NDJSON) of bare
//      `{ "Event": { "System": {...}, "EventData": {...} } }` records with no verdict.
//      These fall back to the same per-EID severity/MITRE derivation as the SIEM importer.
//   3. FLAT CHAINSAW/SIGMA JSON — seen from a Velociraptor artifact that shells out to
//      Chainsaw with a Sigma event-log mapping and streams rows back as VQL: one flattened
//      record per line with the verdict at the TOP level (`Detection`/`Severity`/`Rule
//      Group`/`Authors`/`Status`) instead of a nested `rule{}` object, and the raw System
//      block under `SystemData` (`..._attributes`-suffixed keys) instead of `Event.System`.
//      `EventID`/`Channel`/`EventData`/`Computer` are ALREADY top-level and directly
//      consumable by `mapWindows` as-is — no document-unwrapping needed for this shape, just
//      a different verdict reader (`readFlatSigmaMeta`). Carries no `attack.tXXXX` tags, so
//      MITRE techniques for this shape come only from `mapWindows`'s own per-EID/tradecraft
//      derivation, never from the rule.
//
// The valuable per-EID Windows mapping, IOC/hash extraction, aggregation, sort and cap all
// come from `siemImport.ts` (shared, unit-tested) — this module only NORMALIZES the nested
// EVTX `Event` document into the flat record that mapper expects and OVERLAYS the Sigma
// verdict. No AI call; the artifact's own time is used; events are tagged Chainsaw / EVTX.

import type { Severity } from "./stateTypes.js";
import {
  extractRecords,
  mapWindows,
  aggregateEvents,
  worst,
  isObject,
  str,
  getCI,
  getPath,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { isUnreadableTime } from "./undatedTime.js";
import {
  HostRenameLedger,
  demoteSampleHost,
  resolveRowHost,
  withFormerHostSuffix,
  type RowHost,
} from "./hostIdentity.js";
import { HostRenameMap } from "./hostRenameEvidence.js";
import { mergeHostRenameRecords, type HostRenameRecord } from "./hostRenameRecord.js";
import { loadCollectorInfrastructure } from "./collectorDeployment.js";
import { CollectorFootprintLedger } from "./collectorChildren.js";
import { systemExecutionPid } from "./psSession.js";
import { powerShellUserSid } from "./psAccount.js";
import {
  createDecisionTally,
  tallyRowHost,
  type DecisionTally,
  type ImportDebugRecorder,
} from "./rowDecisionDebug.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { evtxDetectionIdentity, recordContent } from "./siemRecordIdentity.js";
import { hostSummary } from "./importHosts.js";

type Row = Record<string, unknown>;

export interface ChainsawImportOptions {
  // Collapse repetitive identical events into one counted row. Default true.
  aggregate?: boolean;
  // Drop events below this severity floor. Default undefined = keep everything.
  minSeverity?: Severity;
  // Safety cap on emitted events. Default 2000 (overridable via DFIR_MAX_EVENTS).
  maxEvents?: number;
  // Safety cap on emitted IOCs. Default 5000.
  maxIocs?: number;
  // What the case already knows about its hosts (#1495): renames learned by earlier imports, and
  // the collector identities seen — seeded into this file's rename map before any row is read.
  knownRenames?: readonly HostRenameRecord[];
  collectorHostnames?: readonly string[];
  // The host this file came from, when nothing in it says so (#1496): stands in for a row that
  // names no collector, exactly as a flow's client does (#1458) — a per-row Fqdn still wins, a
  // differing Computer becomes a former name. `hostFallbackBasis` records who said so.
  hostFallback?: string;
  hostFallbackBasis?: "collector" | "analyst";
  debug?: ImportDebugRecorder; // this attempt's decision recorder (#1736)
}

export interface ChainsawParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // records found in the container
  kept: number; // events emitted (after aggregation + cap)
  dropped: number; // records not represented (below floor / capped / unparseable)
  groups: number; // distinct event groups before the cap
  detections: number; // Chainsaw rule detections seen (0 ⇒ a pure raw-EVTX dump)
  format: string; // "chainsaw" | "evtx" | "mixed" | "empty"
  hostname: string; // best-effort dominant host
  hosts?: string[]; // every host name read, when more than one (#4374)
  // What this file taught the case (#1495): every rename edge it found and every collector it saw.
  hostRenames: HostRenameRecord[];
  collectorHostnames: string[];
  /** Rows kept with an unreadable time, left undated (#3806). */
  undatedTimes?: number;
}

// Sigma severity vocabulary → our Severity. Chainsaw passes the rule's level straight
// through, so this is the authoritative maliciousness signal for a matched detection.
const SIGMA_LEVEL: Record<string, Severity> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Info",
  info: "Info",
};

// Pull MITRE technique ids (T1059, T1003.001) out of Sigma `attack.tXXXX` tags.
function mitreFromTags(tags: unknown): string[] {
  const out = new Set<string>();
  const push = (s: string): void => {
    for (const m of s.matchAll(/\bt\d{4}(?:\.\d{3})?\b/gi)) out.add(m[0].toUpperCase());
  };
  if (Array.isArray(tags)) for (const t of tags) push(str(t));
  else push(str(tags));
  return [...out];
}

// ───────────────────────────── embedded EVTX extraction ─────────────────────────────

// Find the EVTX `Event` object(s) a record carries. Handles a Chainsaw detection's
// `document.data.Event`, an aggregate detection's `documents[].data.Event`, a bare
// `data.Event`, and a raw `{ Event: {...} }` dump. Returns [] when none is present.
function eventDocs(rec: Row): Row[] {
  const out: Row[] = [];
  const docs = getCI(rec, "documents");
  if (Array.isArray(docs))
    for (const d of docs) {
      const e = pickEvent(d);
      if (e) out.push(e);
    }
  const doc = getCI(rec, "document");
  if (isObject(doc)) {
    const e = pickEvent(doc);
    if (e) out.push(e);
  }
  if (out.length === 0) {
    const e = pickEvent(rec);
    if (e) out.push(e);
  }
  return out;
}

function pickEvent(d: unknown): Row | null {
  if (!isObject(d)) return null;
  const viaData = getPath(d, "data.Event");
  if (isObject(viaData)) return viaData;
  const direct = getCI(d, "Event");
  if (isObject(direct)) return direct;
  // Some shapes put the Event fields directly under `data` (it has a System block).
  const data = getCI(d, "data");
  if (isObject(data) && isObject(getCI(data, "System"))) return data;
  return null;
}

// EVTX EventData renders either as a flat name→value object (the common `evtx` crate /
// Chainsaw form) or as `{ Data: [ { "@Name": "Image", "#text": "..." }, ... ] }`. Normalize
// both to the flat object `mapWindows` reads.
function normalizeEventData(ed: unknown): Row {
  if (!isObject(ed)) return {};
  const data = getCI(ed, "Data");
  if (Array.isArray(data)) {
    const out: Row = {};
    for (const item of data) {
      if (!isObject(item)) continue;
      const name = str(getCI(item, "@Name") ?? getCI(item, "Name")).trim();
      const val = getCI(item, "#text") ?? getCI(item, "text") ?? getCI(item, "value") ?? "";
      if (name) out[name] = val;
    }
    for (const [k, v] of Object.entries(ed)) if (k.toLowerCase() !== "data") out[k] = v;
    return out;
  }
  return ed;
}

function providerName(sys: Row): string {
  return (
    str(getPath(sys, "Provider.#attributes.Name")) ||
    str(getPath(sys, "Provider.Name")) ||
    str(getPath(sys, "Provider_attributes.Name"))
  );
}

function systemTime(sys: Row): string {
  return (
    str(getPath(sys, "TimeCreated.#attributes.SystemTime")) ||
    str(getPath(sys, "TimeCreated.SystemTime")) ||
    str(getCI(sys, "TimeCreated"))
  );
}

// Normalize an EVTX `Event` document into the flat record `mapWindows` consumes
// (`event_id` / `channel` / `event_data` / `@timestamp`) plus the host (System.Computer).
// Which System keys dated and labelled an embedded event (#1736): the order systemTime and
// toFlatRecord read them in. Key names only.
function tallyEventKeys(t: DecisionTally, event: Row): void {
  const sys = isObject(getCI(event, "System")) ? (getCI(event, "System") as Row) : {};
  const timeKey = str(getPath(sys, "TimeCreated.#attributes.SystemTime"))
    ? "System.TimeCreated.#attributes.SystemTime"
    : str(getPath(sys, "TimeCreated.SystemTime"))
      ? "System.TimeCreated.SystemTime"
      : str(getCI(sys, "TimeCreated"))
        ? "System.TimeCreated"
        : "";
  if (timeKey) t.fields.add("timestamp", timeKey);
  else t.observed.add("empty_timestamp");
  if (str(getCI(sys, "Channel"))) t.fields.add("channel", "System.Channel");
  else if (providerName(sys)) t.fallbacks.add("channel_from_provider");
  if (getCI(sys, "EventID") != null) t.fields.add("event_id", "System.EventID");
}

function toFlatRecord(event: Row): { rec: Row; host: string } {
  const sys = isObject(getCI(event, "System")) ? (getCI(event, "System") as Row) : {};
  const channel = str(getCI(sys, "Channel")) || providerName(sys);
  const host = str(getCI(sys, "Computer")).trim();
  const rec: Row = {
    event_id: getCI(sys, "EventID"), // mapWindows unwraps a {#text} form
    channel,
    Keywords: getCI(sys, "Keywords"), // the audit success / failure mark (#4152)
    // The record's own number, carried through so mapWindows can mint the cross-parser record
    // identity (#688) — without it, the same Security.evtx read by Chainsaw and by Hayabusa
    // produced two unrelatable timeline rows for one Windows record.
    EventRecordID: getCI(sys, "EventRecordID"),
    ExecutionProcessID: systemExecutionPid(sys), // the PowerShell session key (#2078)
    SecurityUserID: powerShellUserSid(channel, event), // who ran the script (#4212)
    event_data: normalizeEventData(getCI(event, "EventData")),
    "@timestamp": systemTime(sys),
    message: str(getPath(event, "RenderingInfo.Message")),
  };
  return { rec, host };
}

// ───────────────────────────── per-record mapping ─────────────────────────────

interface SigmaMeta {
  group: string;
  ruleName: string;
  level: string;
  tags: unknown;
  ts: string;
}

function readSigmaMeta(rec: Row): SigmaMeta {
  const rule = isObject(getCI(rec, "rule")) ? (getCI(rec, "rule") as Row) : undefined;
  const pick = (key: string): unknown => (rule ? getCI(rule, key) : undefined) ?? getCI(rec, key);
  return {
    group: str(getCI(rec, "group")),
    ruleName: str(pick("name")) || str(getCI(rec, "title")) || "detection",
    level: str(pick("level")),
    tags: pick("tags") ?? getCI(rec, "tags"),
    ts: str(getCI(rec, "timestamp")),
  };
}

// normalizeTime hands unparseable text back unchanged, so a stamp like `9999-99-99…` or free text
// became the event time and the row fell out of every time view (#2074, as #2063 for Hayabusa).
// Return "" instead: the row is kept and lands undated.
function chainsawTime(raw: string): string {
  if (!raw) return "";
  const out = normalizeTime(raw);
  return Number.isNaN(Date.parse(out)) ? "" : out;
}

// The same rule for the event's own time, which mapWindows read through normalizeTime (#2074).
// Returns a NEW event with an empty time and canonical normalized, the raw text kept as observed,
// so applySigma can fall back to the detection's own readable timestamp.
function withReadableTime(ev: MappedEvent): MappedEvent {
  if (!ev.timestamp || !Number.isNaN(Date.parse(ev.timestamp))) return ev;
  const canonical = ev.canonical
    ? { ...ev.canonical, time: { ...ev.canonical.time, normalized: "" } }
    : undefined;
  return { ...ev, timestamp: "", ...(canonical ? { canonical } : {}) };
}

// Overlay a Chainsaw rule verdict onto a Windows-mapped event in place: raise severity to
// the Sigma level, union the attack-tag MITRE, lead the description with the rule name, and
// key the aggregate by rule (so two different rules on the same event stay distinct).
function applySigma(mapped: MappedEvent, meta: SigmaMeta): MappedEvent {
  const sev = SIGMA_LEVEL[meta.level.toLowerCase()];
  if (sev) mapped.severity = worst(mapped.severity, sev);
  for (const m of mitreFromTags(meta.tags)) if (!mapped.mitre.includes(m)) mapped.mitre.push(m);
  const head = `Chainsaw${meta.group ? `/${meta.group}` : ""}: ${meta.ruleName}`;
  mapped.description = `${head} - ${mapped.description}`.slice(0, 600);
  mapped.aggKey = `chainsaw|${meta.ruleName.toLowerCase()}|${mapped.aggKey}`;
  mapped.sources = ["Chainsaw"];
  if (!mapped.timestamp && meta.ts) mapped.timestamp = chainsawTime(meta.ts);
  return mapped;
}

// A Chainsaw detection that carries no embedded EVTX event (e.g. a non-evtx source) still
// becomes one event from its rule metadata alone, so the verdict is never lost.
function genericDetection(meta: SigmaMeta, host = ""): MappedEvent {
  const head = `Chainsaw${meta.group ? `/${meta.group}` : ""}: ${meta.ruleName}`;
  return {
    timestamp: chainsawTime(meta.ts),
    description: head.slice(0, 600),
    severity: SIGMA_LEVEL[meta.level.toLowerCase()] ?? "Medium",
    mitre: mitreFromTags(meta.tags),
    aggKey: `chainsaw|${meta.ruleName.toLowerCase()}|${meta.ts}`.toLowerCase(),
    sources: ["Chainsaw"],
    ...(host ? { asset: host } : {}),
  };
}

// True when a record looks like a Chainsaw detection (vs a bare EVTX dump record).
function isDetection(rec: Row): boolean {
  return !!(
    getCI(rec, "document") ||
    getCI(rec, "documents") ||
    getCI(rec, "rule") ||
    (getCI(rec, "group") && getCI(rec, "kind"))
  );
}

// ───────────────────────────── flat Chainsaw/Sigma shape ─────────────────────────────
//
// Exported so OTHER importers that might receive this same shape wrapped in their own
// container (e.g. a Velociraptor artifact that shells out to Chainsaw and streams its rows
// back as VQL — velociraptorImport.ts) can recognize and map it identically, instead of
// falling into their own generic/verdict handling and losing the real Severity grading.

// True for the flattened Chainsaw output (input #3 above): the verdict fields sit at the
// top level (Detection/Severity) alongside an already-flat EventID/Channel, so it needs
// neither eventDocs() unwrapping nor isDetection()'s nested-shape check.
export function isFlatChainsawRow(rec: Row): boolean {
  return (
    typeof getCI(rec, "Detection") === "string" &&
    typeof getCI(rec, "Severity") === "string" &&
    getCI(rec, "EventID") != null &&
    (!!getCI(rec, "Channel") || isObject(getCI(rec, "SystemData")))
  );
}

function readFlatSigmaMeta(rec: Row): SigmaMeta {
  return {
    group: str(getCI(rec, "Rule Group")),
    ruleName: str(getCI(rec, "Detection")) || "detection",
    level: str(getCI(rec, "Severity")),
    tags: undefined, // this shape carries no attack.tXXXX tags
    ts: str(getCI(rec, "EventTime")),
  };
}

// Map ONE flat-Chainsaw row (already confirmed via isFlatChainsawRow) into a MappedEvent,
// given a resolved host (the caller's own host-picking convention may differ from ours).
// Always returns a MappedEvent — falls back to genericDetection() when the row's EventID/
// Channel don't resolve through mapWindows (e.g. a non-Windows-shaped edge case).
// The flat hunt row's own columns (#1736): EventTime dates it when the record carries no time.
function tallyFlatRow(t: DecisionTally, rec: Row, rh: RowHost): void {
  t.fallbacks.add("flat_chainsaw_row");
  t.fields.add("rule", "Detection");
  if (getCI(rec, "Channel")) t.fields.add("channel", "Channel");
  t.fields.add("event_id", "EventID");
  tallyRowHost(t, rec, rh);
}

export function mapFlatChainsawRow(rec: Row, host: string, iocSink: Map<string, SiemIoc>): MappedEvent {
  const meta = readFlatSigmaMeta(rec);
  const win = mapWindows(rec, host, iocSink);
  return win ? applySigma(withReadableTime(win), meta) : genericDetection(meta);
}

// ───────────────────────────── top-level parse ─────────────────────────────

const emptyChainsaw = (): ChainsawParseResult => ({
  events: [],
  iocs: [],
  total: 0,
  kept: 0,
  dropped: 0,
  groups: 0,
  detections: 0,
  format: "empty",
  hostname: "",
  hostRenames: [],
  collectorHostnames: [],
});

// What a mapped row's record identity is read from (#3361): the rule and the Windows record it fired
// on, and the row's content for the payload hash (or for the identity, when it has no record number).
interface ChainsawOrigin {
  computer: string;
  channel: string;
  recordId: unknown;
  rule: string;
  payload: Row;
  timestamp: string;
}

// Every record mapped, the collector's footprint resolved: what the aggregation step needs.
interface ChainsawRun {
  opts: ChainsawImportOptions;
  total: number;
  iocSink: Map<string, SiemIoc>;
  hostTally: Map<string, number>;
  mapped: MappedEvent[];
  origins: ChainsawOrigin[]; // index for index with `mapped`
  undated: boolean[]; // index for index: the row's own time is unreadable, so it is kept undated (#3806)
  renames: HostRenameLedger;
  aliases: HostRenameMap;
  detections: number;
  sawEvtx: boolean;
}

const flatOrigin = (rec: Row, meta: SigmaMeta): ChainsawOrigin => {
  const sys = getCI(rec, "SystemData");
  return {
    computer: str(getCI(rec, "Computer")),
    channel: str(getCI(rec, "Channel")),
    recordId: getCI(rec, "EventRecordID") ?? (isObject(sys) ? getCI(sys, "EventRecordID") : undefined),
    rule: meta.ruleName,
    payload: recordContent(rec),
    timestamp: meta.ts,
  };
};

const docOrigin = (flat: Row, computer: string, event: Row, meta: SigmaMeta | null): ChainsawOrigin => ({
  computer,
  channel: str(flat["channel"]),
  recordId: flat["EventRecordID"],
  rule: meta?.ruleName ?? "",
  payload: { rule: meta?.ruleName ?? "", level: meta?.level ?? "", event },
  timestamp: str(flat["@timestamp"]),
});

const verdictOrigin = (rec: Row, meta: SigmaMeta): ChainsawOrigin => ({
  computer: "",
  channel: "",
  recordId: undefined,
  rule: meta.ruleName,
  payload: recordContent(rec),
  timestamp: meta.ts,
});

function collectChainsaw(text: string, opts: ChainsawImportOptions): ChainsawRun | null {
  const { records } = extractRecords(text);
  const total = records.length;
  if (total === 0) return null;

  const iocSink = new Map<string, SiemIoc>();
  const hostTally = new Map<string, number>();
  const mapped: MappedEvent[] = [];
  const origins: ChainsawOrigin[] = [];
  const undated: boolean[] = [];
  const renames = new HostRenameLedger();
  let detections = 0;
  let sawEvtx = false;
  const tally = opts.debug ? createDecisionTally() : undefined;

  // Every event of one record carries the same host verdict: the collector's identity when the row
  // has one (a Velociraptor hunt export routed here), else the record's own Computer. A record
  // written under a former hostname says so in its description instead of becoming a second host
  // (#1417). Only a row with NO collector identity can be a sample-corpus host: a tool may scan a
  // sample set it unpacked next to its own binaries, and a bare Chainsaw file names no other machine
  // than the one inside the record — demoted to Info so it stays in the super-timeline for reference
  // but leaves the forensic view. See hostIdentity.ts and veloDetectionNoise.ts.
  //
  // A bare file (a GUI/notebook export, no Fqdn on any row) can still name its own former hostnames
  // (#1489): the pre-pass below reads the rename evidence every record carries — the flat row as-is,
  // a nested detection through its embedded event(s) — so a record under the old name lands on the
  // current one with the former-name note, and is not a sample corpus either.
  const aliases = HostRenameMap.from(opts.knownRenames, opts.collectorHostnames, opts.hostFallback);
  const fallback = (opts.hostFallback ?? "").trim();
  const basis = opts.hostFallbackBasis ?? "collector";
  const hostOf = (row: Row, recordName?: string): RowHost =>
    resolveRowHost(row, recordName, fallback, aliases, basis);
  for (const rec of records)
    aliases.learn(isFlatChainsawRow(rec) ? [rec] : eventDocs(rec).map((event) => ({ Event: event })));

  // The collector's own PowerShell and what it did (#1488, #1500). `raw` is the Windows record the
  // event came from, in the shape veloDetectionNoise reads: the flat row itself, or the embedded
  // `Event` document. A script block the SYSTEM engine compiled from the collector's tool tree is
  // graded at once (#1477); a SYSTEM block that names NO path, and the Sysmon children and file
  // drops of the spawned process, are held until the whole file has been read and then attributed
  // by process GUID / id — collectorChildren.ts has the bound.
  const ledger = new CollectorFootprintLedger(loadCollectorInfrastructure());
  const push = (ev: MappedEvent, host: RowHost, raw: Row, origin: ChainsawOrigin): void => {
    ev.description = withFormerHostSuffix(ev.description, host.formerName);
    if (host.assetRecord) ev.assetRecord = host.assetRecord; // a bare row's own name, for a rename learned later (#1495)
    demoteSampleHost(ev, host);
    ledger.offer(raw, [ev]);
    renames.note(host, ev.timestamp);
    mapped.push(ev);
    origins.push(origin);
    undated.push(isUnreadableTime(origin.timestamp, ev.timestamp));
  };

  for (const rec of records) {
    if (isFlatChainsawRow(rec)) {
      detections++;
      const rh = hostOf(rec);
      if (rh.asset) hostTally.set(rh.asset, (hostTally.get(rh.asset) ?? 0) + 1);
      sawEvtx = true; // this shape always has EventID/Channel/EventData, i.e. a real EVTX row
      push(mapFlatChainsawRow(rec, rh.asset, iocSink), rh, rec, flatOrigin(rec, readFlatSigmaMeta(rec)));
      if (tally) tallyFlatRow(tally, rec, rh);
      continue;
    }
    const detection = isDetection(rec);
    if (detection) detections++;
    const docs = eventDocs(rec);
    if (docs.length === 0) {
      // A detection with no embedded event → keep the verdict; a non-Windows/empty raw
      // record → nothing to map, counts toward `dropped`.
      if (detection) {
        // Through push, like every other row: the former-name note, the rename marker and the
        // ledger apply to a verdict-only detection too (Codex, review of #1496).
        const rh = hostOf(rec);
        if (rh.asset) hostTally.set(rh.asset, (hostTally.get(rh.asset) ?? 0) + 1);
        const meta = readSigmaMeta(rec);
        push(genericDetection(meta, rh.asset), rh, rec, verdictOrigin(rec, meta));
        tally?.fallbacks.add("verdict_only_detection");
        if (tally) tallyRowHost(tally, rec, rh);
      } else tally?.skipped.add("no_event_document");
      continue;
    }
    const meta = detection ? readSigmaMeta(rec) : null;
    for (const event of docs) {
      const { rec: flat, host: recordName } = toFlatRecord(event);
      // The embedded event dates the record; `rec` (the detection) carries the collector keys.
      const rh = hostOf({ ...rec, Event: event }, recordName);
      const host = rh.asset;
      if (host) hostTally.set(host, (hostTally.get(host) ?? 0) + 1);
      const mappedWin = mapWindows(flat, host, iocSink);
      const win = mappedWin ? withReadableTime(mappedWin) : null;
      const raw: Row = { Event: event };
      const origin = docOrigin(flat, recordName, event, meta);
      if (tally)
        tallyRowHost(tally, { ...rec, Event: event }, rh, recordName ? "System.Computer" : undefined);
      if (!win) {
        if (meta) push(genericDetection(meta, host), rh, raw, origin);
        if (meta) tally?.fallbacks.add("generic_detection");
        else tally?.skipped.add("unmapped_windows_event");
        continue;
      }
      if (tally) tallyEventKeys(tally, event);
      sawEvtx = true;
      if (meta) push(applySigma(win, meta), rh, raw, origin);
      else {
        win.sources = ["EVTX"];
        push(win, rh, raw, origin);
      }
    }
  }
  ledger.resolve();
  tally?.flush(opts.debug);
  return { opts, total, iocSink, hostTally, mapped, origins, undated, renames, aliases, detections, sawEvtx };
}

function aggregateChainsaw(
  run: ChainsawRun,
  rows: MappedEvent[],
  gate: { duplicates: number; provenance?: AggregateProvenance; undatedTimes?: number } = { duplicates: 0 },
): ChainsawParseResult {
  const { opts, total, renames, hostTally, detections, sawEvtx, aliases } = run;
  const { events, groups } = aggregateEvents([...rows, ...renames.events()], {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(gate.provenance ? { provenance: gate.provenance } : {}),
  });

  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  // A file with any rule detection is reported as Chainsaw hunt output; otherwise, if we
  // mapped bare EVTX records, it's a raw evtx_dump.
  const format = detections > 0 ? "chainsaw" : sawEvtx ? "evtx" : "empty";

  return {
    events,
    iocs: [...run.iocSink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    dropped: Math.max(0, total - gate.duplicates - represented),
    groups,
    detections,
    format,
    ...hostSummary(hostTally),
    hostRenames: mergeHostRenameRecords(aliases.records(), renames.records()),
    collectorHostnames: renames.collectorHostnames(),
    undatedTimes: gate.undatedTimes ?? run.undated.filter(Boolean).length,
  };
}

export function parseChainsawReport(text: string, opts: ChainsawImportOptions = {}): ChainsawParseResult {
  const run = collectChainsaw(text, opts);
  return run ? aggregateChainsaw(run, run.mapped) : emptyChainsaw();
}

/**
 * The import path (#3361): every record is mapped first — the rename evidence and the collector's
 * footprint read the whole file, overlap included — and each mapped row is then classified against
 * the case's record ledger, so a row an earlier, overlapping export already brought in is not counted
 * again. Identity is the rule and the Windows record it fired on (siemRecordIdentity.ts). Without a
 * ledger this is parseChainsawReport.
 */
export async function parseChainsawReportGated(
  text: string,
  opts: ChainsawImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<ChainsawParseResult> {
  const ledger = opts.recordLedger;
  if (!ledger) return parseChainsawReport(text, opts);
  const run = collectChainsaw(text, opts);
  if (!run) return emptyChainsaw();
  const identify = createLineIdentifier("chainsaw");
  let undatedTimes = 0; // a duplicate row is not this import's to count (#3806)
  const gated = await gateMappedRecords(
    ledger,
    run.mapped.keys(),
    (i) => {
      const o = run.origins[i];
      return evtxDetectionIdentity("chainsaw", o, o.payload, chainsawTime(o.timestamp), identify);
    },
    (i) => {
      if (run.undated[i]) undatedTimes++;
      return run.mapped[i];
    },
  );
  return aggregateChainsaw(run, gated.rows, {
    duplicates: gated.duplicates,
    provenance: ledger.provenance,
    undatedTimes,
  });
}
