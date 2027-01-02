import type { Severity } from "./stateTypes.js";
import {
  aggregateEvents,
  addIoc,
  oneLine,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { parseCsvRecords } from "./csvImport.js";
import { boundedAggKey, boundedText, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { pinnedClocks, registryNameOfStored, REGISTRY_VERSION } from "./mobileOriginRegistry.js";
import { readOrigin } from "./mobileOriginRead.js";
import type { ImportDebugRecorder } from "./importDebug.js";

// Deterministic importer for iLEAPP / ALEAPP output — iOS and Android logical-extraction parsing.
// No AI call.
//
// SCOPE, STATED PLAINLY: LEAPP writes a REPORT TREE (HTML index, per-artifact HTML, and a
// "_TSV Exports" folder), and this importer takes the TSV files from that folder, one at a time.
// It does not walk the tree or read the HTML. That is a real limit and it is the honest one to
// ship: the TSVs carry the same rows the HTML renders, they are the only text-parseable form, and
// pretending to ingest a directory that the import route hands us as a single file's text would be
// a lie in the plumbing. Importing several artifacts means several imports, which is also how an
// analyst thinks about them ("bring in the call log, then the installed apps").
//
// EVERY COLUMN SET IS DIFFERENT. There are ~250 LEAPP artifacts and no shared schema beyond "one
// column holds a time". So this parser is deliberately generic: find the timestamp column, render
// the remaining columns as `Header: value` pairs, and name the artifact from the filename — which
// is exactly where LEAPP puts it ("Installed Apps.tsv", "Call History.tsv"). A per-artifact mapping
// table would be 250 entries that rot with every LEAPP release.
//
// Info severity throughout, like kapeImport / hindsightImport / macosImport: an extraction row is
// evidence, not a verdict.
//
// A ROW WITH NO CLOCK IS STILL EVIDENCE (#932 item 12). Installed apps, permissions, accounts and
// settings tables carry no time column, and many per-row cells are empty even where one exists.
// The first version dropped every such row — the whole file when no column looked like a time —
// so the artifacts that answer "what was on this phone" never entered the case. Now a row with no
// usable time is imported UNDATED (`timestamp: ""`, the shape memoryImport / yaraImport /
// irisImport already emit); the pipeline renders "(undated)", the super-timeline sorts it after
// every dated row, and the parse result counts it in `undated`.
//
// WHICH CLOCK, PER ROW. A LEAPP table often has several time columns (Timestamp, Created, Last
// Modified) and a row's populated one is not the same for every row. Each row takes the FIRST
// populated recognised column in preference order and names it in the description —
// `[Last Modified: 2026-05-03 09:00:00]` — because "created" and "last modified" are different
// facts and the raw text must stay visible where the normaliser guessed. The unused clocks stay
// as `Header: value` prose. The clock's meaning is part of the aggregation key: two rows with the
// same value in different columns are two events.
//
// THE DESCRIPTION IS THE IDENTITY. Correlation's exact-duplicate pass, the import diff and the
// super-timeline content key all key on timestamp + description, so two long rows that share a
// prefix must stay distinct IN THE DESCRIPTION, not only in the aggregation key: the detail is
// bounded by boundedText (a digest tail replaces the last 17 chars when clipped), every prefix
// component is bounded at the source, and the outer 600-char slice is a defensive bound a test
// proves is never reached.

export type LeappPlatform = "ios" | "android" | "unknown";

export interface LeappImportOptions {
  platform?: LeappPlatform;
  /**
   * The extraction's subject device, as the analyst names it at import (#988). Stamped as the
   * rows' `asset`, which is what the infection-window pass partitions by; without it no window is
   * computed for these rows. Never read from a row: a device a row names is an association.
   */
  device?: string;
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
}

export interface LeappParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  /** Rows imported with no usable time cell (counted in `kept` too — they are events). */
  undated: number;
  /** What the origin registry could say about this file's rows (#988), with its version. */
  origin: LeappOriginCounts;
  format: string; // "leapp-tsv" | "empty"
}

export interface LeappOriginCounts {
  registry: string;
  schemaMatches: number;
  headersDiffer: number;
  notCovered: number;
  excluded: number;
}

// Bounds on the description's prefix components, so the digest tail of the bounded detail can
// never be pushed past the outer slice: label (≤ 6) + artifact + `[clock: raw]` + detail (400).
const ARTIFACT_MAX = 80;
const CLOCK_NAME_MAX = 40;
const CLOCK_RAW_MAX = 40;
const DESCRIPTION_MAX = 600;
/** The origin tag's words (#988): a closed vocabulary plus clipped names, digest-tailed past this. */
const ORIGIN_TAG_MAX = 200;

// Column names LEAPP uses for the row's time, in preference order. Matched case-insensitively and
// as a whole cell, so a "Timestamp Source" column does not win over "Timestamp".
const TIME_COLUMNS = [
  "timestamp",
  "start time",
  "starttime",
  "date",
  "datetime",
  "date/time",
  "time",
  "created",
  "created date",
  "last modified",
  "end time",
];

const URL_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;

function sourceLabel(platform: LeappPlatform): string {
  if (platform === "ios") return "iLEAPP";
  if (platform === "android") return "ALEAPP";
  return "LEAPP";
}

// "Installed Apps.tsv" → "Installed Apps". LEAPP names the file after the artifact, so the filename
// is the only place the artifact's identity appears in a bare TSV.
function artifactName(filename: string): string {
  const base = filename.split(/[\\/]/).pop() ?? filename;
  // An import is stored as "0001_Installed_Apps.tsv". Kept, the number makes every re-import new rows
  // and the underscores keep the name from matching the origin registry's "Installed Apps".
  const name = base
    .replace(/^\d{4,}_/, "")
    .replace(/\.(tsv|txt|csv)$/i, "")
    .trim();
  return (registryNameOfStored(name) ?? name.replace(/_+/g, " ")).slice(0, ARTIFACT_MAX);
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

// Every column that can carry the row's time, in preference order: the exact names first, then a
// "contains" pass that catches "Timestamp (UTC)" and similar. A row takes the first of these whose
// cell is populated.
function timeColumns(headers: readonly string[]): number[] {
  const lower = headers.map((h) => h.trim().toLowerCase());
  const out: number[] = [];
  for (const wanted of TIME_COLUMNS) {
    const i = lower.indexOf(wanted);
    if (i >= 0 && !out.includes(i)) out.push(i);
  }
  // "Visit Timestamp", "Created Timestamp", "SEGB Timestamp" — the spelling most upstream
  // iLEAPP / ALEAPP modules use (#988): a header ENDING in `timestamp` is a clock. A qualifier
  // header ("Timestamp Source", "Timestamp Format") is metadata about a clock, never one.
  lower.forEach((h, i) => {
    if (!out.includes(i) && /\btime\b|\bdate\b|\btimestamp$/.test(h)) out.push(i);
  });
  return out;
}

interface RowClock {
  index: number;
  name: string;
  raw: string;
  /** Normalised UTC ISO, or "" when the raw text does not parse — the row is then undated. */
  timestamp: string;
}

// Date.parse rolls an impossible calendar date over ("2026-02-30" becomes 2 March) in every ISO
// shape — date-only, with a time, with an offset — so the RAW cell's calendar part is checked
// before anything is normalised, and a canonical result must also round-trip through Date
// unchanged (a rolled-over time part). Anything else that parses at all (a shape the normaliser
// passed through) is accepted as before.
const ISO_DATE_PREFIX = /^(\d{4})-(\d{2})-(\d{2})(?:$|[T ])/;
const CANONICAL_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
function hasRealCalendarDate(raw: string): boolean {
  const m = ISO_DATE_PREFIX.exec(raw);
  if (!m) return true; // not an ISO shape — nothing to check here
  const [year, month, day] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (month < 1 || month > 12 || day < 1) return false;
  return day <= new Date(Date.UTC(year, month, 0)).getUTCDate(); // day 0 of the next month = last day
}
function isRealInstant(raw: string, timestamp: string): boolean {
  if (!hasRealCalendarDate(raw)) return false;
  const ms = Date.parse(timestamp);
  if (!Number.isFinite(ms)) return false;
  return !CANONICAL_ISO.test(timestamp) || new Date(ms).toISOString().slice(0, 19) === timestamp.slice(0, 19);
}

// The first candidate whose cell is populated AND parses. A populated cell that does not parse
// ("N/A", "-", an epoch the normaliser does not read) must not mask a later valid clock; when no
// candidate parses, the first populated one is still returned so its raw text stays visible in
// the description, and the row is undated rather than carrying junk in its timestamp.
function rowClock(
  headers: readonly string[],
  cells: readonly string[],
  candidates: readonly number[],
): RowClock | null {
  let unparsed: RowClock | null = null;
  for (const index of candidates) {
    const raw = (cells[index] ?? "").trim();
    if (!raw) continue;
    const name = (headers[index] ?? "").trim().slice(0, CLOCK_NAME_MAX);
    const timestamp = normalizeTime(raw.replace(/^(\d{4}-\d{2}-\d{2}) /, "$1T"));
    if (isRealInstant(raw, timestamp)) return { index, name, raw, timestamp };
    unparsed ??= { index, name, raw, timestamp: "" };
  }
  return unparsed;
}

export function parseLeappTsv(
  input: string,
  filename: string,
  opts: LeappImportOptions = {},
): LeappParseResult {
  const maxIocs = opts.maxIocs ?? 5000;
  const empty: LeappParseResult = {
    events: [],
    iocs: [],
    total: 0,
    kept: 0,
    dropped: 0,
    groups: 0,
    undated: 0,
    origin: { registry: REGISTRY_VERSION, schemaMatches: 0, headersDiffer: 0, notCovered: 0, excluded: 0 },
    format: "empty",
  };

  const trimmed = input.trim();
  if (!trimmed) return empty;

  // Tab-separated is LEAPP's export format; fall back to comma so a re-saved file still reads.
  // Both go through the shared quote-aware parser (embedded delimiters and newlines survive).
  const firstLine = trimmed.split(/\r\n|\r|\n/, 1)[0] ?? "";
  const delimiter = firstLine.includes("\t") ? "\t" : ",";
  if (delimiter === ",") opts.debug?.fallback("comma_delimiter");
  const records = [...parseCsvRecords(trimmed, delimiter)].filter((r) => r.some((c) => c.trim() !== ""));
  if (records.length < 2) return empty;

  const headers = (records[0] ?? []).map((h) => h.trim());
  const rows = records.slice(1);
  const total = rows.length;

  const label = sourceLabel(opts.platform ?? "unknown");
  const artifact = artifactName(filename);
  const platform = opts.platform ?? "unknown";
  // A registered artifact whose headers match the pin may declare upstream's own datetime columns
  // (#1298); otherwise the generic picker, as for every table before it.
  const pinned = pinnedClocks(platform, artifact, headers);
  if (!pinned) opts.debug?.fallback("generic_clock_picker");
  const candidates = pinned ?? timeColumns(headers);
  const iocSink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  let undated = 0;
  const origin: LeappOriginCounts = {
    registry: REGISTRY_VERSION,
    schemaMatches: 0,
    headersDiffer: 0,
    notCovered: 0,
    excluded: 0,
  };
  const device = (opts.device ?? "").trim().slice(0, 120);

  for (const [rowIndex, cells] of rows.entries()) {
    const clock = rowClock(headers, cells, candidates);
    if (!clock?.timestamp) undated++;
    // The column that dated the row, by its header name (#1736); an undated row is kept.
    if (clock?.timestamp) opts.debug?.field("timestamp", headers[clock.index] ?? "");
    else opts.debug?.observed("undated");
    // The origin registry's reading of this row (#988): its facets from its own columns, or the
    // plain statement that the registry does not cover it. Counted per coverage.
    const reading = readOrigin(platform, artifact, headers, cells);
    const coverage = reading.block.registry.coverage;
    if (coverage === "schema-matches" || coverage === "producer-verified") origin.schemaMatches++;
    else if (coverage === "headers-differ") origin.headersDiffer++;
    else if (coverage === "excluded") origin.excluded++;
    else origin.notCovered++;

    const detail = headers
      .map((h, i) => {
        if (i === clock?.index) return "";
        const value = (cells[i] ?? "").trim();
        return value ? `${h}: ${value}` : "";
      })
      .filter(Boolean)
      .join(", ");

    for (const url of cells.join("\t").match(URL_RE) ?? []) {
      addIoc(iocSink, "url", url.slice(0, 500));
      const host = hostOf(url);
      if (host) addIoc(iocSink, "domain", host);
    }

    // Prefix components are each bounded at the source (see the constants above), the detail by
    // boundedText, and the WHOLE description by a digest-tailed bound at DESCRIPTION_MAX — never a
    // raw slice, since the description is the row's identity downstream (#988: the origin tag is
    // part of it, and a raw slice past the tag would collapse two long rows).
    const clockTag = clock ? ` [${clock.name}: ${clock.raw.slice(0, CLOCK_RAW_MAX)}]` : "";
    const originTag = ` [origin: ${boundedTextTo(oneLine(reading.words), ORIGIN_TAG_MAX)}]`;
    const boundedDetail = detail ? boundedText(oneLine(detail)) : "";
    let description = `${label}${artifact ? ` ${artifact}` : ""}${clockTag}${originTag}`;
    if (boundedDetail) description += `: ${boundedDetail}`;
    description = boundedTextTo(description, DESCRIPTION_MAX);
    const canonical = createCanonicalEvent({
      event: { category: "other", type: `mobile-${reading.block.facets.record}` },
      // The clock the row is dated by, stamped by column name (#1363): readOrigin cannot see which
      // clock was chosen, and for App Ops Permissions that choice is the outcome (#1298).
      mobile: clock ? { ...reading.block, clock: { column: clock.name } } : reading.block,
      time: { observed: clock?.raw ?? "", normalized: clock?.timestamp ?? "" },
      evidence: { rawRecords: [{ source: "leapp-tsv", locator: `${artifact}:row:${rowIndex + 1}` }] },
      producer: { importer: "leapp", parserVersion: "1", mappingVersion: REGISTRY_VERSION },
    });

    mapped.push({
      timestamp: clock?.timestamp ?? "",
      description,
      severity: "Info", // extraction rows are evidence, not verdicts
      mitre: [],
      // The row's own content, its clock's NAME and its raw time are all part of the key. Keying
      // on the artifact alone collapsed every row of a file into one event; keying without the
      // time folded rows that differ only in when they happened and kept the first one's clock;
      // keying without the clock name folded "Created" into "Last Modified". Aggregation is meant
      // to fold IDENTICAL rows, and only those — so the row text is NOT case-folded (`/Data` and
      // `/data` are two paths on the filesystems these exports come from); only the artifact name,
      // which is a filename, is. Bounded fields first, the prose last, so the attacker-shaped detail
      // can never push a discriminator past the key's bound.
      // The origin reading and the full device / account the row names sit in the key before the
      // prose (#988): a synced and a local row of one content are two facts, and two devices
      // whose names share a prefix stay two rows however the tag was clipped.
      aggKey: boundedAggKey(
        `leapp|${artifact.toLowerCase()}|${clock?.name ?? ""}|${clock?.raw ?? ""}|${coverage}|${reading.block.facets.acquisition}|${reading.block.device?.name ?? ""}|${reading.block.device?.id ?? ""}|${reading.block.account?.name ?? ""}|${boundedDetail}`,
      ),
      sources: [label],
      canonical,
      ...(device ? { asset: device } : {}),
    });
  }

  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
  });

  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total,
    kept: events.length,
    dropped: Math.max(0, mapped.length - represented),
    groups,
    undated,
    origin,
    format: mapped.length ? "leapp-tsv" : "empty",
  };
}
