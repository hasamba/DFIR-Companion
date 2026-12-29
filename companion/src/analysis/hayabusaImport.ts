// Deterministic importer for Hayabusa (Yamato Security) timelines — the sister of the
// Chainsaw importer. Hayabusa runs Sigma over Windows EVTX and emits an enriched
// *detection timeline*; like Chainsaw it is a detection tool, so the Companion ingests its
// VERDICTS (it does not re-run Sigma). The fourth deterministic ingest path (THOR, SIEM,
// Chainsaw, Hayabusa) — no AI call.
//
// Two output forms are handled, auto-detected:
//   1. JSON / JSONL  (`hayabusa json-timeline [-J]`) — a JSON array, NDJSON, OR the default
//      `json-timeline` output, which is PRETTY-PRINTED objects concatenated with no array
//      wrapper and no commas (handled via `parseConcatenatedJson` in siemImport's extractRecords).
//   2. CSV           (`hayabusa csv-timeline`, the default) — a header row + rows; the
//      Details / ExtraFieldInfo cells are " ¦ "-separated `Key: value` pairs.
//
// Unlike Chainsaw, Hayabusa does NOT embed the raw EVTX `Event` node — it presents the
// matched rule plus already-rendered, ALIASED detail fields (Proc/CmdLine/TgtIP/…). So this
// maps verdict-first: the Sigma rule's `Level` drives severity, its `RuleTitle` leads the
// description, and `MitreTactics`/`MitreTags` (any `Txxxx` ids) become MITRE techniques.
// IOCs/asset/process-chain are pulled from the Details + ExtraFieldInfo fields with the
// SAME generic extractors the SIEM importer uses (reused), so the timeline still carries
// hashes/IPs/files/processes for correlation and the asset↔IoC graph.

import type { Severity } from "./stateTypes.js";
import { parseCsv } from "./csvImport.js";
import {
  extractRecords,
  aggregateEvents,
  flatten,
  genericIocs,
  parseHashes,
  cleanIp,
  addIoc,
  firstStr,
  baseName,
  oneLine,
  str,
  isObject,
  getCI,
  normalizeTime,
  textIocs,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import {
  consolidateHayabusaScriptBlocks,
  isScriptBlockTextKey,
  type HayabusaRecord,
} from "./scriptBlockFragments.js";
import {
  HostRenameLedger,
  demoteSampleHost,
  resolveRowHost,
  withFormerHostSuffix,
  type RowHost,
} from "./hostIdentity.js";
import { HostRenameMap } from "./hostRenameEvidence.js";
import { mergeHostRenameRecords, type HostRenameRecord } from "./hostRenameRecord.js";
import { evtxRecordIdentity } from "./evtxRecordId.js";
import { hayabusaAct, hayabusaActEnvelope } from "./hayabusaAct.js";
import { applyOsBehaviourRules } from "./osBehaviourRules.js";
import { boundedAggKey, foldVolatileIds } from "./aggKey.js";
import {
  createDecisionTally,
  firstPresentKey,
  tallyRowHost,
  type DecisionTally,
  type ImportDebugRecorder,
} from "./rowDecisionDebug.js";
import { createItemSliceClock, yieldFullTurn, yieldSlice, yieldToEventLoop } from "./yieldToEventLoop.js";
import { titleSafe } from "./velociraptorTitle.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier, type LineIdentifier } from "./logRecordIdentity.js";
import { evtxDetectionIdentity } from "./siemRecordIdentity.js";
import { winRowToFlat } from "./veloWinRow.js";
import { refusedShareLabel } from "./windowsShareAccess.js";
import { hostSummary } from "./importHosts.js";

type Row = Record<string, unknown>;

// A Velociraptor artifact that shells out to Hayabusa (Windows.Hayabusa.Rules) streams Hayabusa's own
// Level/Title/Details rows but stamps a Velociraptor `_Source` on each, so the generic Velociraptor
// mapper would claim it and grade most detections Info (4 High vs the 7 the native path surfaces, and
// Hayabusa's rule titles / EIDs are flattened). Route by name to the native importer, gated on a
// Hayabusa-shaped body so a misnamed file isn't mis-routed. One rule for auto-detect (#700) and for the
// Velociraptor pull paths (#1756), so the two can never pick different importers for one file.
export function looksLikeHayabusaNamedExport(filename: string, text: string): boolean {
  return (
    /hayabusa/i.test(filename) && /"(?:Level|RuleTitle|Rule Title)"\s*:/.test(text.trimStart().slice(0, 8192))
  );
}

export interface HayabusaImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  // What the case already knows about its hosts (#1495) — see ChainsawImportOptions.
  knownRenames?: readonly HostRenameRecord[];
  collectorHostnames?: readonly string[];
  // The host this file came from, when nothing in it says so (#1496) — see ChainsawImportOptions.
  hostFallback?: string;
  hostFallbackBasis?: "collector" | "analyst";
  debug?: ImportDebugRecorder; // this attempt's decision recorder (#1736)
  // Velociraptor ran Hayabusa (Windows.Hayabusa.Rules), not the analyst: titles read "Velociraptor
  // Hayabusa:" so the timeline shows which tool produced the row. The source label stays "Hayabusa".
  fromVelociraptor?: boolean;
}

export interface HayabusaParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // records found
  kept: number; // events emitted (after aggregation + cap)
  dropped: number; // records not represented (below floor / capped)
  groups: number; // distinct event groups before the cap
  format: string; // "json" | "csv" | "empty"
  hostname: string;
  hosts?: string[]; // every host name read, when more than one (#4374)
  hostRenames: HostRenameRecord[]; // what this file taught the case (#1495)
  collectorHostnames: string[];
}

// Hayabusa level vocabulary → our Severity. Hayabusa abbreviates in some versions
// (crit/med) and spells out in others (critical/medium); accept both. Its top level is
// `emergency` (`emer`), ABOVE critical — our scale ends at Critical, so it lands there
// rather than in the unknown-level Medium fallback (#1433).
const LEVEL: Record<string, Severity> = {
  emergency: "Critical",
  emer: "Critical",
  critical: "Critical",
  crit: "Critical",
  high: "High",
  medium: "Medium",
  med: "Medium",
  low: "Low",
  informational: "Info",
  info: "Info",
};

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HEX_HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;

// Pull MITRE technique ids (T1059, T1003.001) out of any tactic/tag/title text.
function mitreFromText(...parts: string[]): string[] {
  const out = new Set<string>();
  for (const p of parts) for (const m of p.matchAll(/\bt\d{4}(?:\.\d{3})?\b/gi)) out.add(m[0].toUpperCase());
  return [...out];
}

// Render any field value (string | array | object) to a flat string for scanning.
function flatStr(v: unknown): string {
  if (v == null) return "";
  if (Array.isArray(v)) return v.map(flatStr).join(" ");
  if (isObject(v)) return Object.values(v).map(flatStr).join(" ");
  return String(v);
}

// Hayabusa CSV/JSON timestamp → UTC ISO. CSV is "YYYY-MM-DD HH:MM:SS.fff +HH:MM"; convert
// to ISO (T separator, no space before the offset) then normalize (honors the offset; a
// missing offset is treated as UTC, matching `hayabusa -U`).
function hayaTime(s: string): string {
  const t = s.trim();
  if (!t) return "";
  const iso = t.replace(
    /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*([+-]\d{2}:?\d{2}|Z)?$/,
    (_m, d, hms, tz) => `${d}T${hms}${tz ?? ""}`,
  );
  // normalizeTime hands unparseable text back unchanged, so a stamp like `9999-99-99…` or free
  // text became the event time (#2063). Return "" instead: the row is kept, tallied as
  // empty_timestamp, and the raw text survives in the envelope's observed: field.
  const out = normalizeTime(iso);
  return Number.isNaN(Date.parse(out)) ? "" : out;
}

// Parse a Hayabusa CSV `Details`/`ExtraFieldInfo` cell ("Proc: x ¦ CmdLine: y ¦ …") into a
// field map. JSON timelines already give an object, handled separately.
// The separator is the BROKEN BAR ¦ (U+00A6) — Hayabusa's actual field separator. The previous
// regex `[¦|]` ALSO matched the ASCII pipe | (U+007C), a legitimate character in shell command
// lines (e.g. `echo hello | grep foo`), so a detail value containing a pipe was over-split: the
// tail became an orphan fragment with no `Key:` prefix and was silently dropped, truncating the
// captured command line and any IOCs embedded in the lost tail (#27).
// Hayabusa renders the cell as "Key: value ¦ Key: value", so exactly one space of padding sits on
// each side of the separator and one after each colon. Splitting on /\s*¦\s*/ and trimming removed
// that padding TOGETHER WITH any whitespace the value itself ended in — harmless for `Proc` or
// `DstIP`, but destructive for a script-block slice: a block Windows cut right after "Write-Output "
// came back joined as "Write-Outputvalue", a script that never ran. So split on the bare separator
// and strip only the padding, keeping ordinary fields trimmed exactly as before.
function stripPadding(v: string): string {
  return v.replace(/^ /, "").replace(/ $/, "");
}
export function parseDetailCell(cell: string): Row {
  const out: Row = {};
  for (const part of cell.split("¦")) {
    const idx = part.indexOf(":");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    if (!k) continue;
    const raw = part.slice(idx + 1);
    out[k] = isScriptBlockTextKey(k) ? stripPadding(raw) : raw.trim();
  }
  return out;
}

// Normalize a JSON `Details`/`ExtraFieldInfo` value to a field map. Standard Hayabusa
// json-timeline gives an object (used as-is). Velociraptor's `Windows.Hayabusa.Rules` artifact
// renders Details as a single "Key: value ¦ Key: value" STRING (the CSV cell shape) — parse it on
// the "¦" separator so Proc/Parent/Tgt fields become individually usable; otherwise keep the raw
// string under `Details` (genericIocs still scans its value for hashes/IPs/URLs).
function detailObj(v: unknown): Row {
  if (isObject(v)) return v;
  if (v == null) return {};
  const s = str(v);
  const parsed = s.includes("¦") ? parseDetailCell(s) : {};
  return Object.keys(parsed).length ? parsed : { Details: s };
}

// Common Hayabusa detail-field aliases for the structured correlation fields.
const PROC_KEYS = ["Proc", "Image", "Process", "NewProc", "NewProcessName", "ProcessName"];
const PARENT_KEYS = ["ParentProc", "ParentImage", "ParentProcessName", "PProc", "ParentProcess"];
const PATH_KEYS = ["TgtFile", "TargetFilename", "Path", "File", "FilePath", "Image", "ImageLoaded"];
// The command line and the destination address, under Hayabusa's aliases and the raw Windows names a
// custom profile may keep. Carried as STRUCTURED fields because the rendered subject below cuts every
// value at 120 characters, and the collector-deployment rules (collectorDeployment.ts) must read the
// whole command line to find the MSI name and the whole destination to match the server (#1471).
const CMDLINE_KEYS = ["Cmdline", "CommandLine", "CmdLine"];
const DST_IP_KEYS = ["TgtIP", "DstIP", "DestinationIp"];
const DST_PORT_KEYS = ["TgtPort", "DstPort", "DestinationPort"];
const PROTO_KEYS = ["Proto", "Protocol"];

// The subject shows the first few rendered detail fields. The collector-deployment rules read the
// same ones by NAME, uncut, never from the text: a command in it can imitate any field (#4268).
const SHOWN_FIELDS = 6;
export function hayabusaShownFields(pairs: [string, string][]): Record<string, string> {
  return Object.fromEntries(pairs.slice(0, SHOWN_FIELDS).map(([k, v]) => [k.toLowerCase(), oneLine(v)]));
}

// The refusal a share record states about itself (#4174). Only a row Velociraptor wrote carries the
// Windows record under `_Event`; a plain Hayabusa timeline has no audit mark, so it stays neutral.
function refusedShare(rec: Row, eid: string): string {
  if (eid !== "5140" && eid !== "5145") return "";
  const win = winRowToFlat(rec)?.rec;
  return win ? refusedShareLabel(str(win.channel), Number(win.event_id), win) : "";
}

// Map one Hayabusa record (already field-merged: top-level fields + the parsed details map)
// to a forensic event, pulling IOCs into the sink. Verdict-first; null only if there is no
// usable rule/title at all.
function mapRecord(
  rec: Row,
  details: Row,
  iocSink: Map<string, SiemIoc>,
  fullMessage?: string,
  aliases?: HostRenameMap,
  renames?: HostRenameLedger,
  fallback: { host: string; basis: "collector" | "analyst" } = { host: "", basis: "collector" },
  origin = "Hayabusa",
): { mapped: MappedEvent; host: string; rh: RowHost } | null {
  const ruleTitle = firstStr(rec, ["RuleTitle", "Rule Title", "RuleName", "Title"]);
  const channel = firstStr(rec, ["Channel"]);
  const eid = firstStr(rec, ["EventID", "Event ID", "EventId", "EID"]);
  if (!ruleTitle && !eid) return null;

  // The collector's identity when the row carries one (a hunt export), else the record's Computer;
  // a record written under a former hostname says so instead of becoming a second host (#1417).
  // A bare timeline resolves the record's Computer through the file's own rename evidence (#1489).
  const rh = resolveRowHost(rec, undefined, fallback.host, aliases, fallback.basis);
  const host = rh.asset;
  const level = firstStr(rec, ["Level"]).toLowerCase();
  const severity: Severity = LEVEL[level] ?? "Medium";

  const mitre = mitreFromText(
    flatStr(getCI(rec, "MitreTactics") ?? getCI(rec, "MITRE Tactics")),
    flatStr(getCI(rec, "MitreTags") ?? getCI(rec, "MITRE Tags")),
    flatStr(getCI(rec, "OtherTags") ?? getCI(rec, "Other Tags")),
    ruleTitle,
  );

  // IOCs from the rendered detail fields (+ any ExtraFieldInfo already merged into `details`).
  const pairs: [string, string][] = [];
  flatten(details, pairs);
  genericIocs(pairs, iocSink);
  const { sha256, md5 } = parseHashes(details, details);
  if (sha256) addIoc(iocSink, "hash", sha256);
  else if (md5) addIoc(iocSink, "hash", md5);
  for (const [k, v] of pairs) {
    const val = v.trim();
    const ip = cleanIp(val);
    if (ip && (/ip|addr/i.test(k) || IPV4.test(val))) addIoc(iocSink, "ip", ip);
    if (HEX_HASH.test(val)) addIoc(iocSink, "hash", val.toLowerCase());
  }
  // A rendered script block is free text, and every extractor above is key-driven: `genericIocs`
  // matches on the field NAME, so a C2 url sitting inside the script's body was never read and a
  // Hayabusa 4104 produced no indicators at all (#652). Hayabusa does not share mapWindows — it
  // renders through its own output profile — so the scrape it needs lives here. `fullMessage` is the
  // whole reassembled script when Windows split the block across events; the per-field pass covers
  // the ordinary single-part row, under whichever alias this profile named the field.
  for (const [k, v] of pairs) if (isScriptBlockTextKey(k)) textIocs(v, iocSink);
  if (fullMessage) textIocs(fullMessage, iocSink);

  const procRaw = firstStr(details, PROC_KEYS);
  const parentRaw = firstStr(details, PARENT_KEYS);
  const pathRaw = firstStr(details, PATH_KEYS);
  const processName = procRaw ? baseName(procRaw) : undefined;
  const parentName = parentRaw ? baseName(parentRaw) : undefined;
  if (processName) addIoc(iocSink, "process", processName);
  const commandLine = firstStr(details, CMDLINE_KEYS);
  const dstIp = cleanIp(firstStr(details, DST_IP_KEYS)); // loopback and noise addresses are dropped
  const port = Number.parseInt(firstStr(details, DST_PORT_KEYS), 10);

  // A compact subject from the first few rendered detail fields.
  const subject = pairs
    .slice(0, SHOWN_FIELDS)
    .map(([k, v]) => `${k}=${oneLine(v).slice(0, 120)}`)
    .join(" ");
  // titleSafe: a Sigma title such as "PUA - <tool> Execution" would otherwise be cut at its " - ",
  // the dashboard's title/details boundary, leaving just "PUA" as the title.
  let description = `${origin}: ${ruleTitle ? titleSafe(ruleTitle) : `Event ${eid}`}`;
  if (eid || channel) description += ` (EID ${eid || "?"}${channel ? ` ${channel}` : ""})`;
  const refused = refusedShare(rec, eid);
  if (refused) description += ` [${refused}]`;
  if (subject) description += ` — ${subject}`;
  if (host) description += ` @ ${host}`;
  description = withFormerHostSuffix(description.slice(0, 600), rh.formerName);

  const timestamp = hayaTime(firstStr(rec, ["Timestamp", "@timestamp", "datetime"]));
  renames?.note(rh, timestamp);
  // Identity of the Windows record this detection fired on (#688), so the SAME record read later by
  // Chainsaw (or by the native EVTX path) merges with this row instead of doubling the timeline.
  // Hayabusa emits `RecordID` in its standard/verbose profiles; a profile without it simply mints
  // nothing and behaves as before. A CONSOLIDATED script block is skipped on purpose: it reassembles
  // several 4104 fragments, so it stands for many records and no single id describes it.
  const recordIdentity = fullMessage
    ? undefined
    : evtxRecordIdentity(channel, firstStr(rec, ["RecordID", "Record ID", "RecordId", "EventRecordID"]));
  // A connection's image and peer (#1922). Hayabusa renders a Sysmon EID 3 with TgtPort 7th and Proc
  // 10th — past the 6-field subject — and the fold masked every digit of TgtIP, so a C2 connection
  // aggregated into another image's group. The peer is raw (loopback peers still separate); the image
  // is folded (a versioned directory still groups); source port, PID and PGUID stay out, so a repeat
  // of one connection still aggregates. Both sit before the unbounded subject.
  const rawDst = firstStr(details, DST_IP_KEYS).trim().toLowerCase();
  const peer = rawDst
    ? `|dst=${rawDst}:${firstStr(details, DST_PORT_KEYS).trim()}/${firstStr(details, PROTO_KEYS).trim().toLowerCase()}`
    : "";
  const proc = procRaw ? `|proc=${foldVolatileIds(procRaw.toLowerCase())}` : "";
  // Volatile GUIDs and digit runs are masked so rotating ids aggregate — but never in the HOST.
  // Masking the whole key made WS01, WS02 and WS03 one key, and three hosts came back as one event
  // on the first (#1905). The host sits before the unbounded subject, and the bound keeps a digest
  // of the full key, so a long subject can never push the host or a later difference out of it.
  const aggKey = boundedAggKey(
    `${foldVolatileIds(`hayabusa|${(ruleTitle || eid).toLowerCase()}|${channel.toLowerCase()}|${eid}`)}|${host.toLowerCase()}${proc}${peer}${refused ? "|refused" : ""}|${foldVolatileIds(subject)}`,
  );

  // A write of a file or the start of a process says so on its envelope (#1557), so correlate keeps a
  // write and the launch of that file apart. Every other event keeps no envelope, as before.
  const act = hayabusaAct(eid, channel);
  const canonical = act
    ? hayabusaActEnvelope({
        act,
        eid,
        channel,
        host,
        observed: firstStr(rec, ["Timestamp", "@timestamp", "datetime"]),
        normalized: timestamp,
        recordId: firstStr(rec, ["RecordID", "Record ID", "RecordId", "EventRecordID"]) || undefined,
        path: pathRaw || undefined,
        processName,
        commandLine: commandLine || undefined,
      })
    : undefined;

  const mapped: MappedEvent = {
    timestamp,
    description,
    severity,
    mitre,
    aggKey,
    sources: ["Hayabusa"],
    hayabusaFields: hayabusaShownFields(pairs),
    // The `subject` above cuts every detail field at 120 characters, so a reassembled script block
    // would otherwise reach the analyst truncated to its first line. Carry the whole joined script
    // as the expandable full detail. Only consolidated fragments set this.
    ...(fullMessage ? { message: fullMessage } : {}),
    ...(sha256 ? { sha256 } : {}),
    ...(md5 && !sha256 ? { md5 } : {}),
    ...(pathRaw ? { path: pathRaw } : {}),
    ...(host ? { asset: host } : {}),
    ...(rh.assetRecord ? { assetRecord: rh.assetRecord } : {}), // a bare row's own name (#1495)
    ...(processName ? { processName } : {}),
    ...(parentName ? { parentName } : {}),
    ...(commandLine ? { commandLine } : {}),
    ...(dstIp ? { dstIp } : {}),
    ...(Number.isFinite(port) && port > 0 ? { port } : {}),
    ...(recordIdentity ? { sourceRecordId: recordIdentity } : {}),
    ...(canonical ? { canonical } : {}),
  };
  // A sample-corpus host (veloDetectionNoise.ts) is demoted to Info — but only when the row has NO
  // collector identity, so a renamed host's own history is never mistaken for a foreign sample (#1417).
  demoteSampleHost(mapped, rh);
  return { host, mapped, rh };
}

// Which source keys fed this record's event (#1736): the same candidate lists mapRecord reads.
function tallyRecord(t: DecisionTally, rec: Row, details: Row, rh: RowHost, timestamp: string): void {
  const timeKey = timestamp ? firstPresentKey(rec, ["Timestamp", "@timestamp", "datetime"]) : "";
  if (timeKey) t.fields.add("timestamp", timeKey);
  else t.observed.add("empty_timestamp");
  const ruleKey = firstPresentKey(rec, ["RuleTitle", "Rule Title", "RuleName", "Title"]);
  if (ruleKey) t.fields.add("rule", ruleKey);
  else t.fallbacks.add("event_id_title");
  const eidKey = firstPresentKey(rec, ["EventID", "Event ID", "EventId", "EID"]);
  if (eidKey) t.fields.add("event_id", eidKey);
  if (firstPresentKey(rec, ["Channel"])) t.fields.add("channel", "Channel");
  const procKey = firstPresentKey(details, PROC_KEYS);
  if (procKey) t.fields.add("process", procKey);
  const cmdKey = firstPresentKey(details, CMDLINE_KEYS);
  if (cmdKey) t.fields.add("command_line", cmdKey);
  tallyRowHost(t, rec, rh);
}

// ───────────────────────────── record extraction ─────────────────────────────

// A JSON row → a record whose Details and ExtraFieldInfo are merged into one field map.
function jsonRecord(rec: Row): HayabusaRecord {
  const details: Row = {
    ...detailObj(getCI(rec, "Details")),
    ...detailObj(getCI(rec, "ExtraFieldInfo") ?? getCI(rec, "Extra Field Info")),
  };
  return { rec, details };
}

// A Velociraptor artifact name: dotted segments, as in Windows.Hayabusa.Rules. A plain key such as
// `data` or `HayabusaTags` is never an artifact name.
const ARTIFACT_NAME = /^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$/;
// An artifact that carries Hayabusa verdict rows (Windows.Hayabusa.Rules and variants).
const HAYABUSA_ARTIFACT = /hayabusa/i;

// Velociraptor exports a flow as an artifact map, {"Windows.Hayabusa.Rules":[row, …]} (#1726).
// Auto-detect routes it here by name, and the generic JSON reader would see the map as ONE record
// with no rule title — zero events. Read the rows under the Hayabusa key(s) only: a row from any
// other artifact in the same map is not a Hayabusa verdict and must not be mapped as one. Select by
// the map KEY: the rows carry their own `_Source` (the artifact builds on Windows.Sigma.Base), so
// the row field does not name the artifact. null = not an artifact map; the caller reads it as before.
function artifactMapRows(text: string): Row[] | null {
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch {
    return null; // NDJSON or concatenated objects — not a single map
  }
  if (!isObject(root)) return null;
  // An artifact map only: every key an artifact name holding an array. Anything else (a `{data:[…]}`
  // wrapper, a native record with an array field) stays on the generic reader.
  const all = Object.keys(root);
  if (all.length === 0 || !all.every((k) => ARTIFACT_NAME.test(k) && Array.isArray(root[k]))) return null;
  const keys = all.filter((k) => HAYABUSA_ARTIFACT.test(k));
  if (keys.length === 0) return null;
  return keys.flatMap((k) => (root[k] as unknown[]).filter(isObject));
}

/**
 * JSON rows → records, with split PowerShell 4104 script blocks rejoined — the JSON branch below,
 * shared with the from-disk JSON Lines reader (analysis/hayabusaJsonLinesFile.ts, #3594).
 */
export function hayabusaJsonRecords(rows: readonly Row[]): HayabusaRecord[] {
  // Rejoin any PowerShell 4104 script block Windows split across several events, so one script
  // yields one alert carrying the whole text instead of one alert per fragment.
  return consolidateHayabusaScriptBlocks(rows.map(jsonRecord));
}

/** Records ready to map, and the format the timeline was read as. */
export interface HayabusaExtracted {
  records: HayabusaRecord[];
  format: string;
}

// JSON/JSONL → records (Details already an object). CSV → records (Details a parsed map).
function extractHayabusaRecords(text: string): HayabusaExtracted {
  const trimmed = text.trim();
  if (!trimmed) return { records: [], format: "empty" };

  // A JSON timeline (array or NDJSON) starts with [ or { (or NDJSON of objects).
  if (trimmed[0] === "[" || trimmed[0] === "{") {
    const rows = (trimmed[0] === "{" ? artifactMapRows(trimmed) : null) ?? extractRecords(trimmed).records;
    return { records: hayabusaJsonRecords(rows), format: "json" };
  }

  // CSV timeline.
  const { headers, rows } = parseCsv(trimmed);
  if (headers.length === 0) return { records: [], format: "empty" };
  const out = rows.map((cols) => {
    const rec: Row = {};
    headers.forEach((h, i) => {
      rec[h.trim()] = cols[i] ?? "";
    });
    const detailsCell = firstStr(rec, ["Details"]);
    const extraCell = firstStr(rec, ["ExtraFieldInfo", "Extra Field Info"]);
    const details: Row = { ...parseDetailCell(detailsCell), ...parseDetailCell(extraCell) };
    return { rec, details };
  });
  return { records: consolidateHayabusaScriptBlocks(out), format: "csv" };
}

// ───────────────────────────── top-level parse ─────────────────────────────

const emptyResult = (): HayabusaParseResult => ({
  events: [],
  iocs: [],
  total: 0,
  kept: 0,
  dropped: 0,
  groups: 0,
  format: "empty",
  hostname: "",
  hostRenames: [],
  collectorHostnames: [],
});

// One parse in progress: the extracted records and the sinks the per-record mapping fills. Split out
// so the synchronous parse and the yielding one (#2789) run the same steps in the same order.
interface ParseRun {
  opts: HayabusaImportOptions;
  records: HayabusaRecord[];
  format: string;
  iocSink: Map<string, SiemIoc>;
  hostTally: Map<string, number>;
  mapped: MappedEvent[];
  mappedFrom: HayabusaRecord[]; // the record each `mapped` row came from, index for index (#3361)
  withRaw: { raw: Row; m: MappedEvent }[];
  aliases: HostRenameMap;
  fallback: { host: string; basis: "collector" | "analyst" };
  renames: HostRenameLedger;
  tally: DecisionTally | undefined;
}

function startParse({ records, format }: HayabusaExtracted, opts: HayabusaImportOptions): ParseRun | null {
  if (records.length === 0) return null;
  // The file's own rename evidence, read before any record is attributed (#1489). Only a
  // Velociraptor-wrapped row carries the raw `_Event` the rules read; a plain Hayabusa timeline
  // yields no evidence but still consumes what the wrapped rows of the same file establish.
  const aliases = HostRenameMap.from(opts.knownRenames, opts.collectorHostnames, opts.hostFallback);
  aliases.learn(records.map((r) => r.rec));
  return {
    opts,
    records,
    format,
    iocSink: new Map<string, SiemIoc>(),
    hostTally: new Map<string, number>(),
    mapped: [],
    mappedFrom: [],
    withRaw: [],
    aliases,
    fallback: { host: (opts.hostFallback ?? "").trim(), basis: opts.hostFallbackBasis ?? "collector" },
    renames: new HostRenameLedger(), // one Info marker per (host, former name), as Chainsaw does
    tally: opts.debug ? createDecisionTally() : undefined,
  };
}

// A row Velociraptor wrote: it stamps `_Source` (the artifact) and the client/flow on every row. A
// Velociraptor export dropped in by hand is the same result a hunt pull reads, and must title alike.
function isVelociraptorRow(rec: Row): boolean {
  return (
    typeof getCI(rec, "_Source") === "string" ||
    getCI(rec, "ClientId") != null ||
    getCI(rec, "FlowId") != null
  );
}

function mapOne(run: ParseRun, item: HayabusaRecord): void {
  const { rec, details, fullMessage } = item;
  const { iocSink, aliases, renames, fallback, tally, hostTally } = run;
  const origin = run.opts.fromVelociraptor || isVelociraptorRow(rec) ? "Velociraptor Hayabusa" : "Hayabusa";
  const r = mapRecord(rec, details, iocSink, fullMessage, aliases, renames, fallback, origin);
  if (!r) {
    tally?.skipped.add("no_rule_or_event_id");
    return;
  }
  if (tally) tallyRecord(tally, rec, details, r.rh, r.mapped.timestamp);
  if (r.host) hostTally.set(r.host, (hostTally.get(r.host) ?? 0) + 1);
  run.mapped.push(r.mapped);
  run.mappedFrom.push(item);
  run.withRaw.push({ raw: rec, m: r.mapped });
}

export function parseHayabusaTimeline(text: string, opts: HayabusaImportOptions = {}): HayabusaParseResult {
  const run = startParse(extractHayabusaRecords(text), opts);
  if (!run) return emptyResult();
  for (const item of run.records) mapOne(run, item);
  return finishParse(run);
}

/**
 * `parseHayabusaTimeline` for the import paths (#2789): the same result, but the per-record mapping
 * hands the event loop a turn about every SLICE_BUDGET_MS, so a large timeline no longer stalls
 * `/health`, job polls and every other request for the whole parse.
 */
export async function parseHayabusaTimelineYielding(
  text: string,
  opts: HayabusaImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<HayabusaParseResult> {
  const extracted = extractHayabusaRecords(text);
  await yieldFullTurn(); // #3964: extraction and the rename evidence are two blocks, not one
  return parseHayabusaRecordsYielding(extracted, opts);
}

/** The yielding parse from records already extracted — by the text path or from disk (#3594). */
export async function parseHayabusaRecordsYielding(
  extracted: HayabusaExtracted,
  opts: HayabusaImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<HayabusaParseResult> {
  const run = startParse(extracted, opts);
  if (!run) return emptyResult();
  await yieldToEventLoop(); // extraction is one block; let queued requests in before mapping starts
  const clock = createItemSliceClock();
  for (const item of run.records) {
    mapOne(run, item);
    if (clock.due()) await yieldSlice(clock);
  }
  // finishParse, with a turn between its two whole-file passes (#3964).
  prepareRows(run);
  await yieldToEventLoop();
  const ledger = opts.recordLedger;
  if (!ledger) return aggregateRun(run, run.mapped);
  // #3361: every row is mapped first — the rename evidence and the OS-behaviour rules read the whole
  // file, overlap included — and then classified against the case's record ledger, so a row an
  // earlier, overlapping export already brought in is not counted again.
  const identify = createLineIdentifier("hayabusa");
  const gated = await gateMappedRecords(
    ledger,
    run.mapped.keys(),
    (i) => hayabusaRowIdentity(run.mappedFrom[i], identify),
    (i) => run.mapped[i],
  );
  return aggregateRun(run, gated.rows, { duplicates: gated.duplicates, provenance: ledger.provenance });
}

// The identity of one Hayabusa row: its rule and the Windows record it fired on (siemRecordIdentity.ts).
function hayabusaRowIdentity({ rec, details, fullMessage }: HayabusaRecord, identify: LineIdentifier) {
  const timestamp = firstStr(rec, ["Timestamp", "@timestamp", "datetime"]);
  const rule = firstStr(rec, ["RuleTitle", "Rule Title", "RuleName", "Title"]);
  // The row's content, never its export envelope (a Velociraptor row's client and flow ids differ
  // between two pulls of one result). A consolidated script block stands for several records, so it
  // takes the content hash.
  const payload: Row = { timestamp, rule, level: firstStr(rec, ["Level"]), details, fullMessage };
  return evtxDetectionIdentity(
    "hayabusa",
    {
      computer: firstStr(rec, ["Computer"]),
      channel: firstStr(rec, ["Channel"]),
      recordId: fullMessage ? "" : firstStr(rec, ["RecordID", "Record ID", "RecordId", "EventRecordID"]),
      rule,
    },
    payload,
    hayaTime(timestamp),
    identify,
  );
}

// A parent's handle to its own child at creation, and an AppX update's firewall rule swap (#1621).
// Only a row that carries the parsed record (Velociraptor's Windows.Hayabusa.Rules `_Event`) gives
// the rules their fields; a plain csv/json timeline's rendered Details gives them none, and they
// stay silent (osBehaviourRules.ts).
function prepareRows(run: ParseRun): void {
  applyOsBehaviourRules(run.withRaw);
  run.tally?.flush(run.opts.debug);
}

function finishParse(run: ParseRun): HayabusaParseResult {
  prepareRows(run);
  return aggregateRun(run, run.mapped);
}

function aggregateRun(
  run: ParseRun,
  rows: MappedEvent[],
  gate: { duplicates: number; provenance?: AggregateProvenance } = { duplicates: 0 },
): HayabusaParseResult {
  const { opts, renames, iocSink, hostTally, aliases, format } = run;
  const total = run.records.length;
  const maxIocs = opts.maxIocs ?? 5000;

  const { events, groups } = aggregateEvents([...rows, ...renames.events()], {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(gate.provenance ? { provenance: gate.provenance } : {}),
  });

  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);

  return {
    events,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total,
    kept: events.length,
    dropped: Math.max(0, total - gate.duplicates - represented),
    groups,
    format,
    ...hostSummary(hostTally),
    hostRenames: mergeHostRenameRecords(aliases.records(), renames.records()),
    collectorHostnames: renames.collectorHostnames(),
  };
}
