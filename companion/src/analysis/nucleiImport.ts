// Nuclei (ProjectDiscovery's vulnerability scanner) results, `-jsonl` / `-je` JSON Lines or the
// JSON-array export (#3637). Defender-run: every finding is an EXPOSURE — our weakness at the time
// the scan found it — never attacker activity, so the wording never says an attack happened and the
// timestamp is marked as the scanner's time (`timeBasis: "scan"`, the same marker THOR scan-time rows
// carry, which keeps a gap between scan rows from reading as log tampering).
//
// Deterministic, no AI call. One event per valid finding: no aggregation, so two matchers on one
// target stay two rows (the matcher name is in the description for that reason).
//
// What is kept, and what is not:
//   • severity       Nuclei's own (critical/high/medium → same; low/info/unknown → Info). Info rows
//                    follow the normal rule — super-timeline only, never read by the AI.
//   • description    "Nuclei exposure finding: <name> (<CVE ids>) [<matcher>] at <target>". The CVE
//                    ids come only from `info.classification.cve-id`, validated; the description is
//                    where text search and the KEV matcher read them.
//   • IOCs           the scanned host and IP only. Extracted values stay in the message, never IOCs.
//   • dropped        `request`, `response`, `curl-command` — large, and they can carry live session
//                    tokens. URL userinfo (`user:pass@`) is stripped from anything stored.
//
// Real output shapes this handles (profiled from real scans, values never copied): a bare `host`
// (some versions write a URL), `matched-at` as a URL, host:port or a bare name, no `ip` on dns
// findings, `cve-id: null` rather than `[]`, and an RFC 3339 timestamp with nanoseconds and a local
// offset.

import { boundedTextTo } from "./aggKey.js";
import {
  addIoc,
  cleanIp,
  normalizeTime,
  type SiemEvent,
  type SiemIoc,
  type SiemParseResult,
} from "./siemImport.js";
import type { Severity } from "./stateTypes.js";
import { NUCLEI_SOURCE } from "./vendorGrade.js";

type Row = Record<string, unknown>;

export { NUCLEI_SOURCE }; // the tagger leaves Nuclei's own grade alone — see vendorGrade.ts
export const NUCLEI_DESCRIPTION_PREFIX = "Nuclei exposure finding: ";

const MAX_NAME_LEN = 200;
const MAX_TARGET_LEN = 300;
const MAX_TEMPLATE_LEN = 120;
const MAX_CVES = 10;
const MAX_EXTRACTED = 10;
const MAX_EXTRACTED_LEN = 200;
const MAX_INFO_DESCRIPTION_LEN = 1000;
const CVE_ID = /^CVE-\d{4}-\d{4,7}$/i;
const CWE_ID = /^CWE-\d{1,6}$/i;

const SEVERITY: Record<string, Severity> = { critical: "Critical", high: "High", medium: "Medium" };

export type NucleiEvent = SiemEvent & { timeBasis: "scan" };

export interface NucleiParseResult extends SiemParseResult {
  events: NucleiEvent[];
  /** Records that were not a usable finding: bad JSON, not an object, no template id, no parseable time, no target. */
  skipped: number;
}

const isRow = (v: unknown): v is Row => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

/** A record is a Nuclei finding when it names its template, carries Nuclei's info.severity, and has a target. */
export function looksLikeNuclei(sample: Row | null | undefined): boolean {
  if (!isRow(sample)) return false;
  const info = sample.info;
  return (
    text(sample["template-id"]) !== "" &&
    isRow(info) &&
    typeof info.severity === "string" &&
    (text(sample.host) !== "" || text(sample["matched-at"]) !== "")
  );
}

/** Remove `user:pass@` from every URL in a value, wherever it sits in the text. */
function stripUserinfo(v: string): string {
  return v.replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^/@\s]*@/gi, "$1");
}

/** The bare host of a URL, host:port, bracketed IPv6 or plain name. */
export function nucleiHost(raw: string): string {
  let v = stripUserinfo(raw.trim()).replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  v = v.split(/[/?#]/, 1)[0] ?? "";
  v = v.replace(/^[^@]*@/, "");
  const bracketed = /^\[([0-9a-f:.]+)\](?::\d+)?$/i.exec(v);
  if (bracketed) return bracketed[1].toLowerCase();
  if ((v.match(/:/g) ?? []).length === 1) v = v.replace(/:\d*$/, "");
  return v.toLowerCase();
}

function mapSeverity(raw: unknown): Severity {
  return SEVERITY[text(raw).toLowerCase()] ?? "Info";
}

/** Nuclei's timestamp → millisecond UTC ISO, or "" when it does not parse. */
function scanTime(raw: unknown): string {
  const t = normalizeTime(text(raw));
  const ms = t ? Date.parse(t) : NaN;
  return Number.isFinite(ms) ? new Date(ms).toISOString() : "";
}

function idList(raw: unknown, shape: RegExp, max: number): string[] {
  const list = Array.isArray(raw) ? raw : typeof raw === "string" ? [raw] : [];
  const out = new Set<string>();
  for (const v of list) {
    const id = text(v).toUpperCase();
    if (shape.test(id)) out.add(id);
    if (out.size >= max) break;
  }
  return [...out];
}

function extracted(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((v) => (typeof v === "string" || typeof v === "number" ? stripUserinfo(String(v).trim()) : ""))
    .filter(Boolean)
    .slice(0, MAX_EXTRACTED)
    .map((v) => boundedTextTo(v, MAX_EXTRACTED_LEN));
}

function messageOf(rec: Row, info: Row, template: string, cwes: string[]): string {
  const cls = isRow(info.classification) ? info.classification : {};
  const cvss = typeof cls["cvss-score"] === "number" ? String(cls["cvss-score"]) : "";
  const values = extracted(rec["extracted-results"]);
  const lines = [
    `template: ${template}`,
    text(rec.type) && `type: ${boundedTextTo(text(rec.type), 40)}`,
    text(rec["matcher-name"]) && `matcher: ${boundedTextTo(text(rec["matcher-name"]), 80)}`,
    cwes.length > 0 && `CWE: ${cwes.join(", ")}`,
    cvss && `CVSS: ${cvss}`,
    values.length > 0 && `extracted: ${values.join(" | ")}`,
    text(info.description) &&
      `about: ${boundedTextTo(stripUserinfo(text(info.description)), MAX_INFO_DESCRIPTION_LEN)}`,
  ];
  return lines.filter(Boolean).join("\n");
}

interface Mapped {
  event: NucleiEvent;
  host: string;
  ip: string;
}

/** One Nuclei record → an exposure-finding event, or null when it is not a usable finding. */
function mapFinding(rec: Row): Mapped | null {
  const template = boundedTextTo(text(rec["template-id"]), MAX_TEMPLATE_LEN);
  const info = isRow(rec["info"]) ? rec["info"] : null;
  const timestamp = scanTime(rec.timestamp);
  const ip = cleanIp(text(rec.ip));
  const matchedAt = stripUserinfo(text(rec["matched-at"]));
  const host = nucleiHost(text(rec.host) || matchedAt) || ip;
  const target = matchedAt || stripUserinfo(text(rec.host)) || ip;
  if (!template || !info || !timestamp || !target) return null;

  const cls = isRow(info.classification) ? info.classification : {};
  const cves = idList(cls["cve-id"], CVE_ID, MAX_CVES);
  const cwes = idList(cls["cwe-id"], CWE_ID, MAX_CVES);
  const name = boundedTextTo(text(info.name) || template, MAX_NAME_LEN);
  const matcher = boundedTextTo(text(rec["matcher-name"]), 80);
  const description =
    NUCLEI_DESCRIPTION_PREFIX +
    name +
    (cves.length > 0 ? ` (${cves.join(", ")})` : "") +
    (matcher ? ` [${matcher}]` : "") +
    ` at ${boundedTextTo(target, MAX_TARGET_LEN)}`;

  return {
    host,
    ip,
    event: {
      id: "",
      timestamp,
      timeBasis: "scan",
      description,
      severity: mapSeverity(info.severity),
      mitreTechniques: [],
      ...(host ? { asset: host } : {}),
      sources: [NUCLEI_SOURCE],
      artifactName: template,
      message: messageOf(rec, info, template, cwes),
    },
  };
}

/** The records of a JSONL file or a JSON array, plus how many entries were not JSON objects. */
function records(input: string): { rows: Row[]; bad: number; total: number; format: string } {
  const t = input.trim();
  if (!t) return { rows: [], bad: 0, total: 0, format: "empty" };
  if (t[0] === "[") {
    try {
      const arr: unknown = JSON.parse(t);
      if (Array.isArray(arr)) {
        const rows = arr.filter(isRow);
        return { rows, bad: arr.length - rows.length, total: arr.length, format: "array" };
      }
    } catch {
      /* not one array — read it as lines */
    }
  }
  const rows: Row[] = [];
  let bad = 0;
  for (const line of t.split(/\r\n|\r|\n/)) {
    const l = line.trim();
    if (!l) continue;
    try {
      const v: unknown = JSON.parse(l);
      if (isRow(v)) rows.push(v);
      else bad++;
    } catch {
      bad++;
    }
  }
  return { rows, bad, total: rows.length + bad, format: "ndjson" };
}

function addIocs(sink: Map<string, SiemIoc>, host: string, ip: string): void {
  if (ip) addIoc(sink, "ip", ip);
  if (!host || host === ip) return;
  const hostIp = cleanIp(host);
  if (hostIp) addIoc(sink, "ip", hostIp);
  else if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host)) addIoc(sink, "domain", host);
}

/** Parse a Nuclei JSONL / JSON-array export into exposure-finding events and the scanned-asset IOCs. */
export function parseNuclei(input: string): NucleiParseResult {
  const { rows, total, format } = records(input);
  const sink = new Map<string, SiemIoc>();
  const events: NucleiEvent[] = [];
  const hosts = new Map<string, number>();
  for (const rec of rows) {
    const m = mapFinding(rec);
    if (!m) continue;
    events.push(m.event);
    addIocs(sink, m.host, m.ip);
    if (m.host) hosts.set(m.host, (hosts.get(m.host) ?? 0) + 1);
  }
  const skipped = total - events.length;
  const hostname = [...hosts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
  return {
    events,
    iocs: [...sink.values()],
    total,
    kept: events.length,
    dropped: skipped,
    groups: events.length,
    format,
    hostname,
    skipped,
  };
}
