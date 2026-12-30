// Azure DNS query logs importer (#3691): ASimDnsActivityLogs and DNSQueryLogs. Deterministic (no AI
// call). These tables run to millions of rows, so repeated identical lookups are aggregated while the
// file is read: one row per (table, scope, source, destination, name, type, response code, record
// kind, policy decision, threat) with a record count, the first and last time, and the distinct
// values returned. A file is read line by line from disk (`parseAzureDnsFile`), never as one string.
//
// Grading — only what is suspicious on its own; every ordinary lookup stays Info, so it reaches the
// super-timeline and never the forensic timeline (CLAUDE.md §7):
// - a query a DNS policy BLOCKED (Block / Deny / Drop / Sinkhole) → High
// - a query a DNS security policy ALERTED on → Medium
// - a record carrying a threat-intel category or name → High
// - a long, high-entropy label (possible DNS tunnelling) → Low, T1071.004
// A policy block or a threat tag names no technique on its own. Groups are bounded (a hard cap with
// room kept for graded rows), every omission is counted for the import note, and the event cap is
// the shared one (most severe, then noisiest).

import { isIP } from "node:net";
import { extractRecords, type SiemEvent } from "./siemImport.js";
import { capEvents, maxEventsDefault } from "./eventAggregate.js";
import type { SiemIoc } from "./iocSink.js";
import { rankedIocs, noteIocRank } from "./iocSink.js";
import { isWellFormedIocValue } from "./iocValue.js";
import { isIndicatorName } from "./dnsRecord.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { stampSourceArtifactHash } from "./canonicalArtifactHash.js";
import { breakHashRuns, identityMark, showToken } from "./recordIdentity.js";
import { siemRecordFromLine } from "./siemJsonLinesFile.js";
import { readDecodedText } from "./streamedTextFile.js";
import { readAzureDnsRow, type AzureDnsRow } from "./azureDnsRecord.js";
import { collectingOverCap, collectOverCapLazily } from "./importOverCapScope.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import type { Severity } from "./stateTypes.js";
import { SEVERITY_RANK } from "./stateTypes.js";

export { looksLikeAzureDns } from "./azureDnsRecord.js";

type Row = Record<string, unknown>;

export const AZURE_DNS_SOURCE = "Azure DNS";
/** Distinct groups one import holds; Info groups stop at AZURE_DNS_INFO_GROUPS_MAX. */
export const AZURE_DNS_GROUPS_MAX = 100_000;
export const AZURE_DNS_INFO_GROUPS_MAX = 90_000;
/** Info groups over the Info bound that a tagger rule raised (#3752): their own bound, past the others. */
export const AZURE_DNS_RULE_ADMITTED_MAX = 10_000;
/** Over-bound Info rows graded per import, at most (~0.1 ms each with the bundled rules): a bound on the work. */
export const AZURE_DNS_OVERFLOW_GRADES_MAX = 100_000;
/** Characters of over-bound rows remembered as graded and not raised, so a repeat skips grading. */
const AZURE_DNS_UNRAISED_MEMO_CHARS = 16 * 1024 * 1024;
export const AZURE_DNS_IOCS_MAX = 5_000;
/** A line longer than this is skipped and counted, never parsed. */
export const AZURE_DNS_MAX_LINE_CHARS = 1 << 20;
const ANSWERS_KEPT = 8;
const NAME_SHOWN_MAX = 180;
const VALUE_SHOWN_MAX = 120;
const TUNNEL_LABEL_MIN = 40;
const TUNNEL_ENTROPY_MIN = 3.5;
// Hex carries at most 4 bits per character (hex of plain text ~3.4), so an all-hex label is held to a
// lower bar — never zero: a run of one repeated digit is an identifier, not encoded data.
const HEX_ENTROPY_MIN = 3;
const DNS_TUNNEL_TECHNIQUE = "T1071.004";

const BLOCKED = /^(?:block|den(?:y|ied)|drop|sinkhole)/i;
const ALERTED = /^alert/i;
const HEX_LABEL = /^[0-9a-f]+$/i;

interface Group {
  key: string;
  row: AzureDnsRow; // the group's identity fields (identical across its records, answers aside)
  firstMs: number;
  first: string;
  lastMs: number;
  last: string;
  records: number;
  answers: Set<string>;
  answersMore: number;
  ordinal: number;
  severity: Severity;
  reasons: string[];
  mitre: string[];
  taggerRaisedFrom?: Severity; // the import-time pre-grade raised it from this grade (#3746)
}

export interface AzureDnsParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  /** Lines / records read. */
  total: number;
  /** Records the kept events stand for (EventCount-weighted). */
  represented: number;
  groups: number;
  kept: number;
  /** Lines that were blank-free but not a usable Azure DNS record (no name, no time, other table). */
  skipped: number;
  /** Lines over AZURE_DNS_MAX_LINE_CHARS or not JSON. */
  malformed: number;
  /** Records past the group bound, by kind. */
  overflowInfo: number;
  overflowGraded: number;
  /** Of overflowInfo, records no tagger rule was checked against: a pre-grade bound was full (#3752). */
  overflowUngraded?: number;
  /** Groups the event cap cut. */
  overCap: number;
  /** Domains with no kept row to cite (still IOCs), and domains past the IOC cap. */
  uncitedDomains: number;
  domainsOverCap: number;
  tables: string[];
  format: string;
}

export function shannonEntropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** The first long, high-entropy subdomain label of a valid name; "" when none. GUIDs and hyphenated
 *  host labels (load balancers, app proxies) are not read as tunnelling. */
export function tunnelLabel(name: string, valid: boolean): string {
  if (!valid) return "";
  const labels = name.split(".");
  for (const l of labels.slice(0, -2)) {
    if (l.length < TUNNEL_LABEL_MIN) continue;
    // A hyphen marks a generated host name (load balancers: `<hex>-<hex>`, app proxies), not encoded data.
    if (l.includes("-")) continue;
    const h = shannonEntropy(l.toLowerCase());
    if (h >= (HEX_LABEL.test(l) ? HEX_ENTROPY_MIN : TUNNEL_ENTROPY_MIN)) return l;
  }
  return "";
}

function grade(r: AzureDnsRow): GroupGrade {
  let severity: Severity = "Info";
  const reasons: string[] = [];
  const mitre: string[] = [];
  const raise = (s: Severity) => {
    if (SEVERITY_RANK[s] < SEVERITY_RANK[severity]) severity = s;
  };
  if (r.action && BLOCKED.test(r.action)) {
    raise("High");
    reasons.push(`blocked by DNS policy (${showToken(r.action)})`);
  } else if (r.action && ALERTED.test(r.action)) {
    raise("Medium");
    reasons.push(`DNS security policy alert (${showToken(r.action)})`);
  }
  if (r.threat) {
    raise("High");
    reasons.push(`threat intel: ${clip(showToken(r.threat), VALUE_SHOWN_MAX)}`);
  }
  const label = tunnelLabel(r.queryKey, r.queryValid);
  if (label) {
    raise("Low");
    reasons.push(`possible DNS tunnelling: ${label.length}-character high-entropy label`);
    mitre.push(DNS_TUNNEL_TECHNIQUE);
  }
  return { severity, reasons, mitre };
}

const clip = (s: string, max: number): string => (s.length > max ? `${s.slice(0, max - 1)}…` : s);
const shown = (s: string, max = VALUE_SHOWN_MAX): string => clip(breakHashRuns(showToken(s)), max);

function groupKey(r: AzureDnsRow): string {
  return [
    r.table,
    r.scope,
    r.src,
    r.dst,
    r.queryKey,
    r.type,
    r.rcode,
    r.subtype,
    r.eventType.toLowerCase(),
    r.action.toLowerCase(),
    r.threat.toLowerCase(),
  ].join("\u0001");
}

function verbOf(r: AzureDnsRow): string {
  const t = r.eventType.toLowerCase();
  if (t === "update") return "dynamic update for";
  if (t === "xfr") return "zone transfer of";
  return r.subtype === "response" ? "response to query" : "query";
}

function describe(g: Group): string {
  const r = g.row;
  const mark = identityMark(g.key);
  const parts = [
    `${r.type ? `${shown(r.type, 16)} ` : ""}${verbOf(r)} ${shown(r.query, NAME_SHOWN_MAX)}`,
    `${r.src ? shown(r.src) : "?"} → ${r.dst ? shown(r.dst) : "?"}`,
  ];
  if (r.rcode) parts.push(r.rcode);
  if (g.answers.size) {
    const vals = [...g.answers].map((a) => shown(a, 80)).join(", ");
    parts.push(`returned: ${vals}${g.answersMore ? ` (+${g.answersMore} more)` : ""}`);
  }
  if (r.action && !g.reasons.some((x) => x.includes("policy"))) parts.push(`policy ${shown(r.action, 40)}`);
  parts.push(...g.reasons);
  if (r.scope) parts.push(`${r.table === "DNSQueryLogs" ? "VNet" : "device"} ${shown(r.scope, 80)}`);
  const n = g.records;
  parts.push(`${n} record${n === 1 ? "" : "s"}`);
  return `[${AZURE_DNS_SOURCE} · ${r.table}] ${parts.join(" — ")}${mark}`;
}

function lightEvent(g: Group): SiemEvent {
  return {
    id: "",
    timestamp: new Date(g.firstMs).toISOString(),
    ...(g.records > 1 ? { count: g.records } : {}),
    description: "",
    severity: g.severity,
    mitreTechniques: [],
    aggKey: g.key,
  };
}

/**
 * The groups the event cap keeps. Graded rows first (the shared cut: most severe, then busiest);
 * then the busiest row of every queried name not yet shown, so each name stays findable in the
 * super-timeline; then the busiest of the rest. A whole ASIM day is ~7,000 groups over ~900 names,
 * so at the default cap of 2,000 every name keeps a row.
 */
function selectKept(ordered: Group[], max: number): Set<string | undefined> {
  const cut = (gs: Group[], n: number) =>
    n > 0 ? capEvents(gs.map(lightEvent), n).map((e) => e.aggKey) : [];
  const keep = new Set<string | undefined>(
    cut(
      ordered.filter((g) => g.severity !== "Info"),
      max,
    ),
  );
  const shownNames = new Set(ordered.filter((g) => keep.has(g.key)).map((g) => g.row.queryKey));
  const best = new Map<string, Group>();
  for (const g of ordered) {
    if (keep.has(g.key) || shownNames.has(g.row.queryKey)) continue;
    const b = best.get(g.row.queryKey);
    if (!b || g.records > b.records) best.set(g.row.queryKey, g);
  }
  for (const k of cut([...best.values()], max - keep.size)) keep.add(k);
  for (const k of cut(
    ordered.filter((g) => !keep.has(g.key)),
    max - keep.size,
  ))
    keep.add(k);
  return keep;
}

function toEvent(g: Group): SiemEvent {
  const r = g.row;
  const src = isIP(r.src) ? r.src : "";
  const dst = isIP(r.dst) ? r.dst : "";
  const canonical = createCanonicalEvent({
    event: {
      category: "network",
      type: "dns",
      ...(r.type ? { action: r.type.toLowerCase() } : {}),
      ...(r.rcode ? { outcome: r.rcode } : {}),
    },
    // No envelope source/destination address: a Windows DNS Server response record names the server
    // as its source, so the record's ends are not a peer this importer observed (ARCHITECTURE.md, the
    // `network.source.provenance` trust flag). The ends stay on the row as srcIp / dstIp, as stated.
    network: { protocol: "dns" },
    time: { observed: g.first, normalized: new Date(g.firstMs).toISOString() },
    evidence: { rawRecords: [{ source: `azure-dns:${r.table}`, locator: `record:${g.ordinal + 1}` }] },
    producer: { importer: "azuredns", parserVersion: "1", mappingVersion: "azure-dns-v1" },
  });
  return {
    id: "",
    timestamp: new Date(g.firstMs).toISOString(),
    ...(g.lastMs > g.firstMs ? { endTimestamp: new Date(g.lastMs).toISOString() } : {}),
    ...(g.records > 1 ? { count: g.records } : {}),
    description: describe(g),
    severity: g.severity,
    mitreTechniques: g.mitre,
    ...(g.taggerRaisedFrom ? { taggerRaisedFrom: g.taggerRaisedFrom } : {}),
    canonical,
    aggKey: g.key,
    sources: [AZURE_DNS_SOURCE],
    ...(src ? { srcIp: src } : {}),
    ...(dst ? { dstIp: dst } : {}),
  };
}

/**
 * The group with the tagger's severity rules applied (#3746), BEFORE the cap below reads its grade: this
 * importer cuts with its own cap, so the shared aggregator's pre-grade (#3727) never sees its rows. The
 * rules match the group's final text (record count and answers included), as the settle tagger will.
 * The description built here is dropped; toEvent builds it again for the kept groups alone.
 */
function preGradeGroup(g: Group, grader: RowPreGrader): Group {
  const r = g.row;
  const graded = grader.gradeOne({
    timestamp: new Date(g.firstMs).toISOString(),
    description: describe(g),
    severity: g.severity,
    mitre: g.mitre,
    aggKey: g.key,
    sources: [AZURE_DNS_SOURCE],
    ...(isIP(r.src) ? { srcIp: r.src } : {}),
    ...(isIP(r.dst) ? { dstIp: r.dst } : {}),
  });
  if (graded.severity === g.severity) return g;
  return { ...g, severity: graded.severity, mitre: graded.mitre, taggerRaisedFrom: graded.taggerRaisedFrom };
}

type GroupGrade = Pick<Group, "severity" | "reasons" | "mitre">;

function newGroup(r: AzureDnsRow, key: string, ordinal: number, graded: GroupGrade): Group {
  return {
    key,
    row: { ...r, answers: [] },
    firstMs: r.ms,
    first: r.time,
    lastMs: r.ms,
    last: r.time,
    records: 0,
    answers: new Set(),
    answersMore: 0,
    ordinal,
    ...graded,
  };
}

/** Fold one record into the aggregator's own group. */
function applyRow(g: Group, r: AzureDnsRow, ordinal: number): void {
  g.records += r.weight;
  if (r.ms < g.firstMs) {
    g.firstMs = r.ms;
    g.first = r.time;
    g.ordinal = ordinal;
  }
  if (r.ms > g.lastMs) {
    g.lastMs = r.ms;
    g.last = r.time;
  }
  for (const a of r.answers) {
    if (g.answers.has(a)) continue;
    if (g.answers.size < ANSWERS_KEPT) g.answers.add(a);
    else g.answersMore = Math.min(g.answersMore + 1, 9999);
  }
}

/**
 * What a one-row group's text is built from, beyond its key: the name, policy action and threat as
 * recorded (the key holds their folded forms), the record weight and the answers. Equal here, equal
 * text — so a row this matches was graded already.
 */
function overflowTextKey(r: AzureDnsRow, key: string): string {
  return [key, r.query, r.action, r.threat, r.weight, r.answers.join("\u0003")].join("\u0002");
}

export interface AzureDnsAggregator {
  add(rec: Row | null, malformed?: boolean): void;
  finish(hash?: string, text?: string): AzureDnsParseResult;
}

export function createAzureDnsAggregator(opts: { maxEvents?: number } = {}): AzureDnsAggregator {
  const groups = new Map<string, Group>();
  const tables = new Set<string>();
  let total = 0;
  let skipped = 0;
  let malformed = 0;
  let overflowInfo = 0;
  let overflowGraded = 0;
  // The import's pre-grader, when an import entry point opened one (importPreGradeScope.ts, #3746).
  const preGrader = currentImportPreGrader();
  let ruleAdmitted = 0; // Info groups a rule raised past the Info bound (#3752)
  const unraised = new Set<string>();
  let unraisedChars = 0;
  let overflowGrades = 0;
  let overflowUngraded = 0;

  function addRow(r: AzureDnsRow, ordinal: number): void {
    tables.add(r.table);
    const key = groupKey(r);
    const g = groups.get(key) ?? admit(r, key, ordinal);
    if (g) applyRow(g, r, ordinal);
  }

  // A new group, or undefined when its bound is full. An Info group over the Info bound gets one more
  // chance: the tagger's rules, on the group this row alone would make (#3752).
  function admit(r: AzureDnsRow, key: string, ordinal: number): Group | undefined {
    const graded = grade(r);
    const base = groups.size - ruleAdmitted;
    if (graded.severity !== "Info") {
      if (base >= AZURE_DNS_GROUPS_MAX) return void (overflowGraded += r.weight);
    } else if (base >= AZURE_DNS_INFO_GROUPS_MAX) {
      if (!raisedOverBound(r, key, ordinal, graded)) return void (overflowInfo += r.weight);
      ruleAdmitted++;
    }
    const g = newGroup(r, key, ordinal, graded);
    groups.set(key, g);
    return g;
  }

  // True when a rule raises the would-be group and the rule-admitted bound has room. Its own bound,
  // outside the base-graded one, so no group admitted today loses its place. The work is bounded: a
  // memo of the rows already graded and not raised (by every field their text is built from) spares a
  // repeated lookup the grading, and at most AZURE_DNS_OVERFLOW_GRADES_MAX rows are graded per import.
  function raisedOverBound(r: AzureDnsRow, key: string, ordinal: number, graded: GroupGrade): boolean {
    if (!preGrader) return false;
    const seen = overflowTextKey(r, key);
    if (unraised.has(seen)) return false;
    if (ruleAdmitted >= AZURE_DNS_RULE_ADMITTED_MAX || overflowGrades >= AZURE_DNS_OVERFLOW_GRADES_MAX) {
      overflowUngraded += r.weight; // said in the import note: coverage ended here
      return false;
    }
    overflowGrades++;
    const probe = newGroup(r, key, ordinal, graded);
    applyRow(probe, r, ordinal);
    if (preGradeGroup(probe, preGrader) !== probe) return true;
    if (unraisedChars + seen.length <= AZURE_DNS_UNRAISED_MEMO_CHARS) {
      unraised.add(seen);
      unraisedChars += seen.length;
    }
    return false;
  }

  return {
    add(rec, isMalformed = false) {
      const ordinal = total++;
      if (isMalformed || !rec) {
        if (isMalformed) malformed++;
        else skipped++;
        return;
      }
      const r = readAzureDnsRow(rec);
      if (!r) {
        skipped++;
        return;
      }
      addRow(r, ordinal);
    },
    finish(hash, text) {
      if (preGrader) for (const [key, g] of groups) groups.set(key, preGradeGroup(g, preGrader));
      const ordered = [...groups.values()].sort((a, b) => a.firstMs - b.firstMs || a.ordinal - b.ordinal);
      // Cut on light rows first (the cap reads severity, count and time only), then build the
      // description and envelope for the kept rows alone: 90,000 envelopes cost tens of seconds.
      const keep = selectKept(ordered, opts.maxEvents ?? maxEventsDefault());
      const capped = ordered.filter((g) => keep.has(g.key)).map(toEvent);
      const events = hash || text !== undefined ? stampSourceArtifactHash(capped, text ?? "", hash) : capped;
      if (collectingOverCap())
        collectOverCapLazily(
          ordered.filter((g) => !keep.has(g.key)),
          (cut) => cut.map(toEvent),
        ); // #4384: envelopes built as they are written
      const iocs = domainIocs(groups, new Set(events.map((e) => e.aggKey ?? "")));
      return {
        events,
        iocs: iocs.list,
        total,
        represented: events.reduce((n, e) => n + (e.count ?? 1), 0),
        groups: groups.size,
        kept: events.length,
        skipped,
        malformed,
        overflowInfo,
        overflowGraded,
        ...(overflowUngraded ? { overflowUngraded } : {}),
        overCap: ordered.length - events.length,
        uncitedDomains: iocs.uncited,
        domainsOverCap: iocs.overCap,
        tables: [...tables].sort(),
        format: [...tables].sort().join("+") || "empty",
      };
    },
  };
}

// Every distinct valid queried domain is an IOC (the #2626 validation: an indicator name AND a
// well-formed domain value). One that a kept row stated cites those rows; one whose every row was cut
// by the event cap is still an IOC (the lookup happened) with no citation. Returned addresses and
// client addresses are not IOCs: nothing in a DNS record shows a contact.
function domainIocs(
  groups: Map<string, Group>,
  keptKeys: Set<string>,
): { list: SiemIoc[]; uncited: number; overCap: number } {
  const sink = new Map<string, SiemIoc & { sourceAggKeys: string[] }>();
  const rank = new Map<string, number>();
  for (const g of groups.values()) {
    const name = g.row.queryKey;
    if (!g.row.queryValid || !isIndicatorName(name) || !isWellFormedIocValue("domain", name)) continue;
    const id = `domain:${name}`;
    const entry = sink.get(id) ?? { type: "domain" as const, value: name, sourceAggKeys: [] };
    if (keptKeys.has(g.key)) entry.sourceAggKeys.push(g.key); // local until returned; no copy per row (#4032)
    sink.set(id, entry);
    noteIocRank(rank, [id], g.severity);
  }
  const list = rankedIocs(sink, rank, AZURE_DNS_IOCS_MAX).map((c) =>
    c.sourceAggKeys?.length ? c : { type: c.type, value: c.value },
  );
  return {
    list,
    uncited: list.filter((c) => !c.sourceAggKeys?.length).length,
    overCap: sink.size - list.length,
  };
}

function addLine(agg: AzureDnsAggregator, line: string): void {
  if (!line.trim()) return;
  if (line.length > AZURE_DNS_MAX_LINE_CHARS) return agg.add(null, true);
  const rec = siemRecordFromLine(line);
  agg.add(rec, rec === null);
}

/**
 * Lines split on CR or LF, with the length bound enforced WHILE splitting: a line that grows past
 * `max` is dropped through its next terminator and yielded once as `null` (counted malformed), so a
 * corrupt multi-gigabyte tail never becomes one string.
 */
export async function* boundedLines(
  chunks: AsyncIterable<string>,
  max = AZURE_DNS_MAX_LINE_CHARS,
): AsyncGenerator<string | null, void, undefined> {
  let carry = "";
  let dropping = false;
  for await (const chunk of chunks) {
    let from = 0;
    for (let i = 0; i < chunk.length; i++) {
      const c = chunk.charCodeAt(i);
      if (c !== 10 && c !== 13) continue;
      if (dropping) dropping = false;
      else yield carry + chunk.slice(from, i);
      carry = "";
      from = i + 1;
    }
    if (dropping) continue;
    carry += chunk.slice(from);
    if (carry.length > max) {
      carry = "";
      dropping = true;
      yield null;
    }
  }
  if (carry && !dropping) yield carry;
}

/** Whole-text parse: JSON Lines, or one JSON value read the SIEM importer's way (an array, or a
 *  `records` / `value` / `data` … container — the containers detection samples inside). */
export function parseAzureDns(text: string, opts: { maxEvents?: number } = {}): AzureDnsParseResult {
  const agg = createAzureDnsAggregator(opts);
  const body = text.replace(/^\uFEFF/, "").trim();
  let whole = false;
  if (body.startsWith("[") || body.startsWith("{")) {
    try {
      JSON.parse(body);
      whole = true;
    } catch {
      whole = false; // JSON Lines
    }
  }
  if (whole) for (const rec of extractRecords(body).records) agg.add(rec);
  else for (const line of body.split(/\r\n|\r|\n/)) addLine(agg, line);
  return agg.finish(undefined, text);
}

/** A JSON Lines file read from disk line by line (a 3.5 GB export never becomes one string). */
export async function parseAzureDnsFile(
  path: string,
  opts: { maxEvents?: number; signal?: AbortSignal; chunkBytes?: number; maxLineChars?: number } = {},
): Promise<AzureDnsParseResult> {
  const agg = createAzureDnsAggregator(opts);
  const text = readDecodedText(path, { signal: opts.signal, chunkBytes: opts.chunkBytes });
  for await (const line of boundedLines(text.chunks, opts.maxLineChars)) {
    if (line === null) agg.add(null, true);
    else addLine(agg, line);
  }
  return agg.finish(text.sourceArtifactHash());
}
