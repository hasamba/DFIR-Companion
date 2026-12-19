// Deterministic importer for YARA CLI scan output (`yara -s -m [-g] <rules> <target>`). YARA is a
// DETECTOR, so this consumes its verdict (which rule matched which file) rather than evaluating rules
// itself — the same "ingest the tool's output" stance as the Chainsaw/Hayabusa/Snort importers, and
// consistent with the product principle (CLAUDE.md). There is no pre-existing importer for raw YARA
// output, so this is the one genuinely-new importer in the external-tools feature (#211).
//
// YARA's default text output is one MATCH-HEADER line per (rule, file):
//
//   EvilRule [apt,trojan] [author="x",score=85,sha256="ab…"] C:\evidence\a.dll
//   0x1a2b:$s1: 4d 5a 90 00
//   0x3c4d:$s2: this program cannot be run
//
// The optional `[…]` blocks are tags (`-g`, comma list, no `=`) and/or metadata (`-m`, key=value).
// `-s` adds indented `0xOFFSET:$id:` string-match lines under the header. YARA output carries NO
// timestamp (it's a scan result), so events are undated and mergeDelta stamps them at import time.
// Severity defaults to Medium (a match is a real detection) and is bumped ONLY on an explicit rule-meta
// signal (score / threat_level / severity) — never inferred from the rule name. Matched file → file IOC;
// hash meta → hash IOC. Pure, no AI. Reuses siemImport's helpers.

import type { Severity } from "./stateTypes.js";
import { boundedAggKey } from "./aggKey.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { createCodeTally, createFieldTally, recordAggregation } from "./parseDebugTally.js";
import {
  aggregateEvents,
  addIoc,
  oneLine,
  type MappedEvent,
  type SiemIoc,
  type SiemParseResult,
  maxEventsDefault,
} from "./siemImport.js";

export interface YaraImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder; // this attempt's import debug recorder (#1736)
}

export const YARA_SOURCE = "YARA";

const STRING_LINE = /^\s*0x[0-9a-fA-F]+:(\$[A-Za-z0-9_*]+):/;
const HEADER_LINE = /^[A-Za-z_]\w*\s+\S/;
const HEX_HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;
const MITRE_RE = /\bT\d{4}(?:\.\d{3})?\b/g;
// A tail that looks like a scanned path/file (has a separator or a dotted extension) — used to gate
// DETECTION so an arbitrary "Word something" log line isn't mistaken for a YARA header.
const PATHISH = /[\\/]|\.[A-Za-z0-9]{1,8}(?:$|\s)/;

interface YaraMatch {
  rule: string;
  file: string;
  tags: string[];
  meta: Record<string, string>;
  strings: string[];
}

// Split a metadata block on commas, honoring double-quoted values (which may contain commas).
function splitMeta(block: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let inQ = false;
  for (const ch of block) {
    if (ch === '"') {
      inQ = !inQ;
      cur += ch;
    } else if (ch === "," && !inQ) {
      parts.push(cur);
      cur = "";
    } else cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts;
}

// Parse a YARA match-header line into rule + tags + meta + file. Returns null if it isn't a header.
function parseHeader(line: string): YaraMatch | null {
  const m = line.match(/^([A-Za-z_]\w*)\s+(.*)$/);
  if (!m) return null;
  const rule = m[1];
  let rest = m[2].trim();
  const tags: string[] = [];
  const meta: Record<string, string> = {};
  // Consume leading `[ … ]` blocks: a block containing `=` is metadata, otherwise a tag list.
  while (rest.startsWith("[")) {
    const end = rest.indexOf("]");
    if (end < 0) break;
    const block = rest.slice(1, end);
    rest = rest.slice(end + 1).trim();
    if (block.includes("=")) {
      for (const kv of splitMeta(block)) {
        const eq = kv.indexOf("=");
        if (eq <= 0) continue;
        const k = kv.slice(0, eq).trim().toLowerCase();
        let v = kv.slice(eq + 1).trim();
        if (v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1);
        if (k) meta[k] = v;
      }
    } else {
      for (const t of block.split(",")) {
        const tt = t.trim();
        if (tt) tags.push(tt);
      }
    }
  }
  const file = rest.trim();
  if (!file) return null;
  return { rule, file, tags, meta, strings: [] };
}

// A CSV header + data row has at least this many comma fields on both lines (#3240).
const MIN_CSV_FIELDS = 3;
// A BSD syslog line (`Jan  1 10:00:00 host …`): its month reads as a rule name and a trailing IPv4
// octet as a dotted extension, so it is never counted as a match header (#3240, sample from #3223).
const BSD_SYSLOG_PREFIX = /^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s/;

// Comma field count of one line, honoring double-quoted values (same quoting idea as splitMeta) and
// skipping commas inside `[…]`, so a YARA header's comma-separated tag / meta blocks never count.
function csvFieldCount(line: string): number {
  let count = 1;
  let inQ = false;
  let depth = 0;
  for (const ch of line) {
    if (ch === '"') inQ = !inQ;
    else if (inQ) continue;
    else if (ch === "[") depth++;
    else if (ch === "]") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) count++;
  }
  return count;
}

// A CSV header followed by a data row of the same width (≥ MIN_CSV_FIELDS). Its two-word first column
// name plus a "/" or dotted header name otherwise passes as a YARA header when the file has one row.
function looksLikeCsvHeaderRow(lines: readonly string[]): boolean {
  if (lines.length < 2 || STRING_LINE.test(lines[1])) return false;
  const width = csvFieldCount(lines[0]);
  return width >= MIN_CSV_FIELDS && csvFieldCount(lines[1]) === width;
}

// Is this text YARA CLI scan output? True when a meaningful share of the first lines are match-headers
// (with a path-ish target) or `-s` string lines. Pure. Conservative so a stray log line doesn't trip it.
export function looksLikeYara(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trimEnd()) // `/\s+$/` was quadratic on a padded line (#3881)
    .filter((l) => l.trim())
    .slice(0, 100);
  if (!lines.length || looksLikeCsvHeaderRow(lines)) return false;
  let headers = 0;
  let strings = 0;
  for (const l of lines) {
    if (STRING_LINE.test(l)) {
      strings++;
      continue;
    }
    if (HEADER_LINE.test(l) && !BSD_SYSLOG_PREFIX.test(l)) {
      const h = parseHeader(l.trim());
      if (h && PATHISH.test(h.file)) headers++;
    }
  }
  return headers >= 1 && headers + strings >= lines.length * 0.5;
}

// Exported for memoryYaraMappingContext.ts (#1148): MemProcFS's own yara.csv export has no
// score/threat_level meta fields, so severityFromMeta({}) is a deterministic Medium — the same
// honest default this generic path already uses, not a MemProcFS-specific invention.
export function severityFromMeta(meta: Record<string, string>): Severity {
  const score = Number(meta.score ?? meta.severity_score ?? "");
  const level = (meta.threat_level ?? meta.threatlevel ?? meta.severity ?? "").toLowerCase();
  if ((Number.isFinite(score) && score >= 90) || level === "critical") return "Critical";
  if ((Number.isFinite(score) && score >= 70) || level === "high") return "High";
  return "Medium";
}

// Which meta keys severityFromMeta and the hash columns actually read for one match (#1736): the
// key NAMES only, tallied for the import debug recorder, never a value.
function tallyYaraKeys(
  meta: Record<string, string>,
  sha: string | undefined,
  md5: string | undefined,
  fields: ReturnType<typeof createFieldTally>,
  decisions: ReturnType<typeof createCodeTally>,
): void {
  const scoreKey = ["score", "severity_score"].find((k) => meta[k] !== undefined);
  const levelKey = ["threat_level", "threatlevel", "severity"].find((k) => meta[k] !== undefined);
  if (scoreKey) fields.add("severity", scoreKey);
  if (levelKey) fields.add("severity", levelKey);
  if (!scoreKey && !levelKey) decisions.add("default_severity");
  if (sha) fields.add("hash", "sha256");
  if (md5) fields.add("hash", "md5");
}

export function mitreFromYara(tags: string[], meta: Record<string, string>): string[] {
  const hay = [...tags, ...Object.values(meta)].join(" ");
  const out = new Set<string>();
  for (const m of hay.matchAll(MITRE_RE)) out.add(m[0].toUpperCase());
  return [...out];
}

// The scanned path is this key's whole discriminator, and it is the only field that can exhaust the
// length bound — a recursive scan of a deep tree reaches 400 characters on the directory alone, and
// two files under it then collapse into ONE row whose path, hash and description come from whichever
// match was applied last. boundedAggKey keeps a digest of the full key in that case, so they stay two
// findings. See aggKey.ts for the rule this follows (#670).
//
// Unlike the Velociraptor YARA path there is no host to lead with: YARA CLI output has no host field,
// and the import seam hands this module text and nothing else. The one host-bearing form the format
// can carry is a UNC target (\\HOST\C$\…), which is already inside the path and diverges long
// before the bound.
function yaraAggKey(rule: string, file: string): string {
  return boundedAggKey(`yara|${rule.toLowerCase()}|${file.toLowerCase()}`);
}

// Parse YARA scan output into the shared SIEM result shape (aggregated + capped). Pure.
export function parseYaraOutput(text: string, opts: YaraImportOptions = {}): SiemParseResult {
  const matches: YaraMatch[] = [];
  let cur: YaraMatch | null = null;
  let unrecognized = 0;
  const fields = createFieldTally();
  const decisions = createCodeTally();

  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+$/, "");
    if (!line.trim()) continue;
    const sm = line.match(STRING_LINE);
    if (sm) {
      if (cur && cur.strings.length < 20) cur.strings.push(sm[1]);
      continue;
    }
    const h = HEADER_LINE.test(line.trim()) ? parseHeader(line.trim()) : null;
    if (h) {
      cur = h;
      matches.push(h);
      continue;
    }
    cur = null; // an unrecognized line ends the current match's string run
    unrecognized += 1;
  }
  if (unrecognized) opts.debug?.skipped("unrecognized_line", unrecognized);

  const sink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = matches.map((ev) => {
    if (ev.file && ev.file !== "-") addIoc(sink, "file", ev.file.slice(0, 300));
    for (const key of ["hash", "sha256", "md5", "sha1", "imphash"]) {
      const v = ev.meta[key]?.trim();
      if (v && HEX_HASH.test(v)) addIoc(sink, "hash", v.toLowerCase());
    }
    const sha = HEX_HASH.test((ev.meta.sha256 ?? "").trim())
      ? ev.meta.sha256.trim().toLowerCase()
      : undefined;
    const md5 = HEX_HASH.test((ev.meta.md5 ?? "").trim()) ? ev.meta.md5.trim().toLowerCase() : undefined;
    tallyYaraKeys(ev.meta, sha, md5, fields, decisions);
    const desc =
      `YARA: ${ev.rule} matched ${ev.file}` +
      (ev.tags.length ? ` [${ev.tags.join(", ")}]` : "") +
      (ev.strings.length ? ` (${ev.strings.slice(0, 8).join(", ")})` : "");
    return {
      timestamp: "", // no event time in YARA output — mergeDelta stamps it at import time
      description: oneLine(desc).slice(0, 600),
      severity: severityFromMeta(ev.meta),
      mitre: mitreFromYara(ev.tags, ev.meta),
      aggKey: yaraAggKey(ev.rule, ev.file),
      sources: [YARA_SOURCE],
      path: ev.file.slice(0, 300),
      ...(sha ? { sha256: sha } : {}),
      ...(md5 ? { md5 } : {}),
    };
  });

  const total = matches.length;
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  fields.flush(opts.debug);
  decisions.flush((code, n) => opts.debug?.fallback(code, n));
  recordAggregation(opts.debug, mapped.length, groups, events.length);

  return {
    events,
    iocs: [...sink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    dropped: Math.max(0, total - represented),
    groups,
    format: "yara",
    hostname: "",
  };
}
