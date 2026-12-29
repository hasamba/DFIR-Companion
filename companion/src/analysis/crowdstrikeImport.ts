// Deterministic importer for CrowdStrike Falcon sensor exports (#2592): Event Search, Falcon
// LogScale and Next-Gen SIEM exports (`#event_simpleName`) and Falcon Data Replicator records
// (`event_simpleName`), as a JSON array, NDJSON or CSV.
//
// The generic SIEM importer could read these files but lost what makes them useful: it dated rows by
// the sensor's send time instead of `ContextTimeStamp`, found no host, dropped the remote address of a
// connection, extracted no IOC, graded every row Low and folded digits in its aggregation key, so all
// connections on a host collapsed into one row. This importer reads each event family itself
// (crowdstrikeMap.ts), labels every row `CrowdStrike Falcon` (so the case's main-source family is
// `crowdstrike` and hunts use CQL), and aggregates without folding identities away.
//
// Pure, deterministic, no AI call.

import { stampSourceArtifactHash } from "./canonicalEvent.js";
import {
  extractRecords,
  aggregateEvents,
  maxEventsDefault,
  type MappedEvent,
  type SiemIoc,
  type SiemParseResult,
} from "./siemImport.js";
import { parseCsv } from "./csvImport.js";
import { CROWDSTRIKE_SOURCE, eventName, field } from "./crowdstrikeFields.js";
import { mapCrowdstrikeRecord, sensorHost } from "./crowdstrikeMap.js";
import { alertRecords, isCrowdstrikeAlert, mapCrowdstrikeAlert } from "./crowdstrikeAlert.js";
import { crowdstrikeTime } from "./crowdstrikeTime.js";
export { crowdstrikeTime };
import type { Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { createCodeTally, createFieldTally, recordAggregation } from "./parseDebugTally.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import {
  createProviderIdentifier,
  crowdstrikePayload,
  crowdstrikeRecordId,
} from "./providerRecordIdentity.js";
import { hostSummary } from "./importHosts.js";

type Row = Record<string, unknown>;

export { CROWDSTRIKE_SOURCE };

export interface CrowdstrikeImportOptions {
  aggregate?: boolean; // collapse identical events into one counted row. Default true.
  minSeverity?: Severity; // drop events below this floor. Default: keep everything.
  maxEvents?: number; // safety cap on emitted events (most severe first). Default DFIR_MAX_EVENTS.
  maxIocs?: number; // safety cap on emitted IOCs. Default 5000.
  debug?: ImportDebugRecorder;
  // The uploaded file's text when `text` is a subset rebuilt from it (a split LogScale export, Part 3),
  // so every row keeps the hash of the artifact the analyst actually imported.
  sourceText?: string;
  // With sourceText: each row's record index in that original file, so evidence locators point there.
  recordIndexes?: readonly number[];
  // A second provenance label appended AFTER "CrowdStrike Falcon" on every row (#2666: "CrowdStrike
  // NG-SIEM" for rows an analyst-approved search brought in). Appended, so the origin facet and the
  // main-source family (caseMainSource.ts) still read CrowdStrike Falcon.
  extraSource?: string;
}

function withExtraSource<T extends { sources?: string[] }>(events: T[], extra: string | undefined): T[] {
  if (!extra) return events;
  return events.map((e) => {
    const sources = e.sources?.length ? e.sources : [CROWDSTRIKE_SOURCE];
    return sources.includes(extra) ? e : { ...e, sources: [...sources, extra] };
  });
}

/** A Falcon sensor row: an event name AND the sensor's host identity (`aid` or `ComputerName`). */
export function isCrowdstrikeRecord(rec: unknown): boolean {
  if (!rec || typeof rec !== "object" || Array.isArray(rec)) return false;
  const r = rec as Row;
  return eventName(r) !== "" && (field(r, "aid") !== "" || field(r, "ComputerName") !== "");
}

const isMetaKey = (k: string): boolean => k[0] === "@" || k[0] === "#";

/**
 * A LogScale / Next-Gen SIEM row wrapping third-party data (Part 3): no Falcon event name, and either
 * the raw log in `@rawstring` with `#repo`/`#type`, or the parsed vendor record under `Vendor` (an
 * object, or dotted `Vendor.…` keys) next to at least one LogScale `@`/`#` metadata key.
 */
export function isCrowdstrikeWrapper(rec: unknown): boolean {
  if (!rec || typeof rec !== "object" || Array.isArray(rec)) return false;
  const r = rec as Row;
  if (eventName(r) !== "") return false;
  if (field(r, "@rawstring") !== "" && (field(r, "#repo") !== "" || field(r, "#type") !== "")) return true;
  const keys = Object.keys(r);
  const vendor =
    (r["Vendor"] !== null && typeof r["Vendor"] === "object" && !Array.isArray(r["Vendor"])) ||
    keys.some((k) => k.startsWith("Vendor."));
  return vendor && keys.some(isMetaKey);
}

/** The sensor or wrapper signature on a lowercased CSV header set. */
export function crowdstrikeCsvSig(h: Set<string>): boolean {
  if ((h.has("#event_simplename") || h.has("event_simplename")) && (h.has("aid") || h.has("computername")))
    return true;
  if (h.has("@rawstring") && (h.has("#repo") || h.has("#type"))) return true;
  const keys = [...h];
  return keys.some((k) => k.startsWith("vendor.")) && keys.some(isMetaKey);
}

// ───────────────────────────── reading ─────────────────────────────

export function readCrowdstrikeRecords(text: string): { records: Row[]; format: string } {
  const t = text.replace(/^\uFEFF/, "").trim();
  if (t[0] === "{" && t.includes('"resources"')) {
    // The Falcon API envelope `{ meta, resources: [...], errors }` (alerts / detects, Part 2).
    try {
      const alerts = alertRecords(JSON.parse(t));
      if (alerts) return { records: alerts, format: "falcon-api" };
    } catch {
      /* not one JSON document — fall through to NDJSON */
    }
  }
  if (t[0] === "{" || t[0] === "[") return extractRecords(t);
  const { headers, rows } = parseCsv(t);
  if (!headers.length) return { records: [], format: "csv" };
  const names = headers.map((h) => h.trim());
  return {
    records: rows.map((cols) => Object.fromEntries(names.map((h, i) => [h, cols[i] ?? ""]))),
    format: "csv",
  };
}

// ───────────────────────────── parse ─────────────────────────────

// One parse's sinks and tallies, shared by the plain and the gated parse.
function createParseState() {
  return {
    sink: new Map<string, SiemIoc>(),
    hostTally: new Map<string, number>(),
    fields: createFieldTally(),
    skipped: createCodeTally(),
    noted: createCodeTally(),
  };
}
type ParseState = ReturnType<typeof createParseState>;

const countHost = (s: ParseState, asset: string | undefined): void => {
  if (asset) s.hostTally.set(asset, (s.hostTally.get(asset) ?? 0) + 1);
};

function mapAlert(s: ParseState, rec: Row, recordIndex: number): MappedEvent[] {
  const rows = mapCrowdstrikeAlert(rec, recordIndex, s.sink);
  rows.forEach((a) => countHost(s, a.asset));
  s.fields.add("timestamp", "alert");
  return rows;
}

// The host is counted by the caller, before the ledger can skip a row already imported (#4374).
function mapSensor(s: ParseState, rec: Row, recordIndex: number): MappedEvent | null {
  const time = crowdstrikeTime(rec);
  const m = mapCrowdstrikeRecord(rec, time?.iso ?? "", recordIndex, s.sink);
  if (!m) {
    s.skipped.add("no_event_simplename");
    return null;
  }
  if (time) s.fields.add("timestamp", time.from);
  else s.noted.add("empty_timestamp");
  if (m.asset) {
    s.fields.add("host", field(rec, "ComputerName") ? "ComputerName" : "aid");
  } else s.noted.add("missing_host");
  return m;
}

interface IndexedRecord {
  rec: Row;
  recordIndex: number;
}

/** The upload's records split into API alerts and sensor rows, each with its evidence index. */
function splitRecords(s: ParseState, records: unknown[], opts: CrowdstrikeImportOptions) {
  const alerts: IndexedRecord[] = [];
  const sensor: IndexedRecord[] = [];
  for (const [i, rec] of records.entries()) {
    const recordIndex = opts.recordIndexes?.[i] ?? i;
    if (!rec || typeof rec !== "object") s.skipped.add("not_an_object");
    else (isCrowdstrikeAlert(rec) ? alerts : sensor).push({ rec: rec as Row, recordIndex });
  }
  return { alerts, sensor };
}

function finishCrowdstrike(
  s: ParseState,
  text: string,
  read: { records: unknown[]; format: string },
  mapped: MappedEvent[],
  opts: CrowdstrikeImportOptions,
  duplicates = 0,
  provenance?: AggregateProvenance,
): SiemParseResult {
  s.fields.flush(opts.debug);
  s.skipped.flush((code, n) => opts.debug?.skipped(code, n));
  s.noted.flush((code, n) => opts.debug?.observed(code, n));
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
  recordAggregation(opts.debug, mapped.length, groups, events.length);
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events: stampSourceArtifactHash(withExtraSource(events, opts.extraSource), opts.sourceText ?? text),
    iocs: [...s.sink.values()].slice(0, opts.maxIocs ?? 5000),
    total: read.records.length,
    kept: events.length,
    // A record the ledger skipped as already imported is not "dropped" (#3361).
    dropped: Math.max(0, read.records.length - duplicates - represented),
    groups,
    format: read.format,
    ...hostSummary(s.hostTally),
  };
}

export function parseCrowdstrikeExport(text: string, opts: CrowdstrikeImportOptions = {}): SiemParseResult {
  const read = readCrowdstrikeRecords(text);
  const s = createParseState();
  const mapped: MappedEvent[] = [];
  for (const [i, rec] of read.records.entries()) {
    const recordIndex = opts.recordIndexes?.[i] ?? i;
    if (!rec || typeof rec !== "object") s.skipped.add("not_an_object");
    else if (isCrowdstrikeAlert(rec)) mapped.push(...mapAlert(s, rec, recordIndex));
    else {
      countHost(s, sensorHost(rec));
      const m = mapSensor(s, rec, recordIndex);
      if (m) mapped.push(m);
    }
  }
  return finishCrowdstrike(s, text, read, mapped, opts);
}

/**
 * The import path (#3361): every sensor event is classified against the case's record ledger before it
 * is aggregated, so an event an earlier, overlapping export (or search) already brought in is not
 * counted again. Identity is the host (`aid`) + the event's own id. API alerts are not gated: each is
 * already its own row under its composite id. Without a ledger this is parseCrowdstrikeExport.
 */
export async function parseCrowdstrikeExportGated(
  text: string,
  opts: CrowdstrikeImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<SiemParseResult> {
  if (!opts.recordLedger) return parseCrowdstrikeExport(text, opts);
  const read = readCrowdstrikeRecords(text);
  const s = createParseState();
  const { alerts, sensor } = splitRecords(s, read.records, opts);
  sensor.forEach(({ rec }) => countHost(s, sensorHost(rec)));
  const identify = createProviderIdentifier("crowdstrike");
  const { rows, duplicates } = await gateMappedRecords(
    opts.recordLedger,
    sensor,
    ({ rec }) =>
      identify(rec, crowdstrikeRecordId(rec), crowdstrikeTime(rec)?.iso ?? "", crowdstrikePayload(rec)),
    ({ rec, recordIndex }) => mapSensor(s, rec, recordIndex),
  );
  const mapped = [...alerts.flatMap(({ rec, recordIndex }) => mapAlert(s, rec, recordIndex)), ...rows];
  return finishCrowdstrike(s, text, read, mapped, opts, duplicates, opts.recordLedger.provenance);
}
