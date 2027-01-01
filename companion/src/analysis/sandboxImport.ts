// Deterministic importer for malware-sandbox detonation reports — CAPEv2 and CrowdStrike
// Falcon Sandbox (Hybrid Analysis). The twelfth deterministic ingest path; no AI call.
//
// A sandbox report is the cleanest "ingest a verdict" case: the sandbox already detonated the
// sample and emitted its verdict (score / family), a list of behavioural SIGNATURES (each a
// detection with its own severity + ATT&CK), and the observed artefacts (dropped/extracted
// files, network hosts/domains/URLs). We map the verdict + each signature to forensic events
// and harvest every hash/domain/IP/URL as an IOC. NOT a detection engine — we consume the
// sandbox's output.
//
// One report = one JSON object (an array of reports is also accepted). The format is
// auto-detected: CAPEv2 (`info` + `signatures`/`target`) vs Falcon Sandbox (`verdict` +
// `sha256`/`threat_score`).

import { boundedAggKey } from "./aggKey.js";
import { createHash } from "node:crypto";
import type { LabIntelRecord, Severity } from "./stateTypes.js";
import { SANDBOX_PREFIX } from "./labIntel.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { recordAggregation } from "./parseDebugTally.js";
import type { SampleAssociationFact, ReportMembership } from "./canonicalSampleLineage.js";
import {
  aggregateEvents,
  cleanIp,
  addIoc,
  str,
  isObject,
  getCI,
  getPath,
  oneLine,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";

type Row = Record<string, unknown>;

const MAX_LINEAGE_FACTS = 256;
const HASH_LENGTHS = { sha256: 64, sha1: 40, md5: 32 } as const;
// A stable, greppable aggKey prefix so parseSandboxReport can route lineage carriers through
// their OWN aggregation pool, separate from verdict/signature events — see the cap-survival
// comment at the lineage event's own construction below (design review H1).
const LINEAGE_AGGKEY_PREFIX = "sandbox|cape|lineage|";

// CAPE's own `name` field is a deduplicated LIST of basenames, not a scalar string — this
// codebase's own `str()` returns "" for an array, so reading it as a plain string silently drops
// every dropped-file name (#932 item 8 design review, M2).
function strList(v: unknown): string[] {
  const raw = Array.isArray(v) ? v : v === undefined || v === null ? [] : [v];
  return raw.map((x) => str(x).trim()).filter(Boolean);
}

// Truncates to the sampleLineage schema's own field length caps — untrusted report content is
// clipped, never rejected, matching every other importer's "bound, don't throw" convention.
function clip(s: string | undefined, max: number): string | undefined {
  return s ? s.slice(0, max) : undefined;
}

function hashSetFrom(row: Row): { sha256?: string; sha1?: string; md5?: string } | undefined {
  const out: { sha256?: string; sha1?: string; md5?: string } = {};
  for (const algo of Object.keys(HASH_LENGTHS) as (keyof typeof HASH_LENGTHS)[]) {
    const v = str(getCI(row, algo)).trim().toLowerCase();
    if (v.length === HASH_LENGTHS[algo] && /^[0-9a-f]+$/.test(v)) out[algo] = v;
  }
  return out.sha256 || out.sha1 || out.md5 ? out : undefined;
}

export interface SandboxImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder; // this attempt's import debug recorder (#1736)
}

export interface SandboxParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // reports parsed
  kept: number; // events emitted (after aggregation + cap)
  dropped: number;
  groups: number;
  signatures: number; // signature detections seen
  format: string; // "capev2" | "falcon" | "mixed" | "empty"
  // One registry record per (sample, run) — what the model learns about the sample, attached at
  // merge time to the incident events that carry its hash. See labIntel.ts. Records whose sha256
  // does not normalise are dropped by upsertLabIntel, so this may hold fewer than `total`.
  labIntel: LabIntelRecord[];
}

const HEX_HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function mitreFromText(...parts: string[]): string[] {
  const out = new Set<string>();
  for (const p of parts) for (const m of p.matchAll(/\bt\d{4}(?:\.\d{3})?\b/gi)) out.add(m[0].toUpperCase());
  return [...out];
}
function flatStr(v: unknown): string {
  if (v == null) return "";
  if (Array.isArray(v)) return v.map(flatStr).join(" ");
  if (isObject(v)) return [...Object.keys(v), ...Object.values(v).map(flatStr)].join(" ");
  return String(v);
}

function addHash(sink: Map<string, SiemIoc>, v: unknown): void {
  const h = str(v).trim().toLowerCase();
  if (HEX_HASH.test(h)) addIoc(sink, "hash", h);
}
function addDomain(sink: Map<string, SiemIoc>, v: unknown): void {
  const d = str(v).trim().replace(/\.$/, "").toLowerCase();
  if (d && !IPV4.test(d) && DOMAIN.test(d)) addIoc(sink, "domain", d);
}
function addUrl(sink: Map<string, SiemIoc>, v: unknown): void {
  const u = str(v).trim();
  if (/^https?:\/\//i.test(u)) addIoc(sink, "url", u.slice(0, 300));
}
function addAnyIp(sink: Map<string, SiemIoc>, v: unknown): void {
  const raw = isObject(v) ? str(getCI(v, "ip")) : str(v);
  const ip = cleanIp(raw);
  if (ip) addIoc(sink, "ip", ip);
}
function addFile(sink: Map<string, SiemIoc>, v: unknown): void {
  const f = str(v).trim();
  if (f && f !== "-" && f.length > 1 && !/^https?:/i.test(f)) addIoc(sink, "file", f.slice(0, 300));
}
function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

// ───────────────────────────── severity ─────────────────────────────

function score10Severity(n: number): Severity {
  if (n >= 7) return "High";
  if (n >= 4) return "Medium";
  if (n > 0) return "Low";
  return "Info";
}
// CAPE/Cuckoo signature severity is 1 (low) .. 3 (high).
function capeSigSeverity(n: number): Severity {
  if (n >= 3) return "High";
  if (n === 2) return "Medium";
  return "Low";
}
function falconVerdictSeverity(verdict: string, _score: number): Severity {
  const v = verdict.toLowerCase();
  if (/malicious/.test(v)) return "High";
  if (/suspicious/.test(v)) return "Medium";
  if (/no specific threat/.test(v)) return "Low";
  return "Info"; // whitelisted / clean / unknown
}
function falconSigSeverity(human: string, threatLevel: number): Severity {
  const h = human.toLowerCase();
  if (/malicious/.test(h) || threatLevel >= 2) return "High";
  if (/suspicious/.test(h) || threatLevel === 1) return "Medium";
  if (/informative|clean|benign/.test(h)) return "Info";
  return "Low";
}

// ───────────────────────────── CAPEv2 ─────────────────────────────

// "No behavioural signatures recorded" — not "no behaviour": dropped files, processes and network
// artifacts are extracted independently of the signature list, so a signature-less report can still
// hold recorded behaviour. What zero signatures does mean is that the sandbox's own detections
// fired nothing, and that is not the same as clean.
// One report-controlled display field, bounded so several of them cannot crowd out what follows.
function clipField(v: string): string {
  const t = oneLine(v).trim();
  return t.length > 80 ? t.slice(0, 79) + "…" : t;
}

function coverageNote(signatureCount: number, duration: string, errors: string): string {
  if (signatureCount > 0) return "";
  const detail = [
    duration ? `duration ${duration}` : "",
    errors ? `errors: ${oneLine(errors).slice(0, 120)}` : "",
  ]
    .filter(Boolean)
    .join("; ");
  return ` — no behavioural signatures recorded, coverage unknown${detail ? ` (${detail})` : ""}`;
}

function mapCape(
  report: Row,
  sink: Map<string, SiemIoc>,
): { events: MappedEvent[]; intel: LabIntelRecord | null } {
  const out: MappedEvent[] = [];
  const tfile = isObject(getPath(report, "target.file")) ? (getPath(report, "target.file") as Row) : {};
  const sha256 = str(getCI(tfile, "sha256"));
  const md5 = str(getCI(tfile, "md5"));
  const name = str(getCI(tfile, "name")) || str(getPath(report, "target.url"));
  const malscore = Number(getCI(report, "malscore") ?? getPath(report, "info.score")) || 0;
  const family = str(getCI(report, "malfamily")) || flatStr(getCI(report, "detections")).split(" ")[0] || "";
  const time = normalizeTime(str(getPath(report, "info.started")));
  // The report's own analysis id. Two detonations of one sample are two runs — the aggKey carries it
  // so they stay two rows, and the registry keys on it.
  const runId = str(getPath(report, "info.id"));
  // FIRST in every description, before any report-derived text: the super-timeline dedupes on
  // (time, text, host), so two runs must differ in text, and a marker after a 600-char clip of a
  // long family name would not survive to make them differ.
  const runTag = runId ? ` [run ${runId}]` : "";
  const sigNames: string[] = [];
  // Silence is not a clean verdict. A report with no behavioural signatures may have timed out,
  // lacked a dependency, or found its C2 dead — so the verdict row says what it can: that no
  // signatures were recorded, coverage is unknown, and how long the run lasted / what it reported.
  const coverage = coverageNote(
    asArray(getCI(report, "signatures")).length,
    str(getPath(report, "info.duration")),
    flatStr(getPath(report, "debug.errors")),
  );

  if (sha256) addHash(sink, sha256);
  if (md5) addHash(sink, md5);
  if (name && /[\\/.]/.test(name)) addFile(sink, name);

  // The sample verdict event.
  out.push({
    timestamp: time,
    // Bounded fields FIRST — prefix, run, coverage, score — and the report-controlled free text
    // (family, sample name) last and clipped, so no field the sample chose can push the coverage
    // warning past the 600-character limit. Same rule as an aggregation key.
    description:
      `${SANDBOX_PREFIX.capeVerdict}${runTag}${coverage} score ${malscore}/10 — ${clipField(family) || "analysis"} — ${clipField(name) || sha256.slice(0, 16) || "sample"}${sha256 ? ` (sha256 ${sha256.slice(0, 12)}…)` : ""}`.slice(
        0,
        600,
      ),
    severity: score10Severity(malscore),
    mitre: [],
    origin: "lab",
    aggKey: boundedAggKey(`sandbox|cape|sample|${sha256 || name}|${runId}`.toLowerCase()),
    sources: ["CAPEv2"],
    ...(sha256 ? { sha256 } : {}),
    ...(md5 && !sha256 ? { md5 } : {}),
  });

  // One event per behavioural signature (the detections).
  for (const s of asArray(getCI(report, "signatures"))) {
    if (!isObject(s)) continue;
    const sname = str(getCI(s, "name"));
    const sdesc = str(getCI(s, "description"));
    if (!sname && !sdesc) continue;
    if (sname) sigNames.push(sname);
    const mitre = mitreFromText(
      flatStr(getCI(s, "ttp")),
      flatStr(getCI(s, "attack")),
      flatStr(getCI(s, "references")),
      sname,
      sdesc,
    );
    out.push({
      timestamp: time,
      description:
        `${SANDBOX_PREFIX.capeSignature}${runTag} ${sname || sdesc}${sname && sdesc ? ` — ${oneLine(sdesc).slice(0, 200)}` : ""}`.slice(
          0,
          600,
        ),
      severity: capeSigSeverity(Number(getCI(s, "severity")) || 1),
      mitre,
      origin: "lab",
      aggKey: boundedAggKey(`sandbox|cape|sig|${sname.toLowerCase()}|${sha256}|${runId}`),
      sources: ["CAPEv2"],
      ...(sha256 ? { sha256 } : {}),
    });
  }

  // Dropped files + extracted CAPE payloads → file/hash IOCs, and (#932 item 8) a report-scoped
  // association fact per object: "this report listed object X while analyzing target Y" — never
  // a parent/child descent claim, since CAPE's own report structure has no field identifying which
  // process or object actually produced a dropped/payload entry (RECOMMENDATION-932.8.md).
  const facts: SampleAssociationFact[] = [];
  // Every validated digest an already-recorded fact carries maps back to that SAME fact — a
  // dropped entry with sha256+md5 and its own incomplete CAPE.payloads copy carrying only that
  // SAME md5 must still merge into one fact (design review M2: keying on one "preferred" algorithm
  // let a partial-hash duplicate silently become a second, disconnected fact).
  const factByDigest = new Map<string, SampleAssociationFact>();
  let lineageNotCited = 0;
  let lineageMalformed = 0;
  const targetHashes = hashSetFrom(tfile);
  const targetName = clip(strList(getCI(tfile, "name"))[0], 300);

  function union(existing: string[] | undefined, added: string[]): string[] | undefined {
    if (!added.length) return existing;
    const merged = [...new Set([...(existing ?? []), ...added])].slice(0, 20);
    return merged.length ? merged : undefined;
  }

  function collectLineage(d: Row, membership: ReportMembership): void {
    const objectHashes = hashSetFrom(d);
    if (!objectHashes) {
      lineageMalformed += 1;
      return;
    }
    const digestKeys = Object.values(objectHashes);
    const existing = digestKeys.map((h) => factByDigest.get(h)).find(Boolean);
    const objectNames = strList(getCI(d, "name"))
      .slice(0, 20)
      .map((n) => clip(n, 300)!);
    const objectGuestPaths = strList(getCI(d, "guest_paths"))
      .slice(0, 20)
      .map((p) => clip(p, 500)!);
    const capeType = clip(str(getCI(d, "cape_type")).trim(), 200);
    const capeTypeCodeRaw = getCI(d, "cape_type_code");
    const capeTypeCode = typeof capeTypeCodeRaw === "number" ? capeTypeCodeRaw : undefined;

    if (existing) {
      if (!existing.reportedIn.includes(membership)) existing.reportedIn.push(membership);
      // Widen the recorded identity with any digest this occurrence adds (e.g. the first
      // occurrence had only md5, this one also carries sha256) — never lose an algorithm.
      existing.objectHashes = { ...objectHashes, ...existing.objectHashes };
      existing.objectNames = union(existing.objectNames, objectNames);
      existing.objectGuestPaths = union(existing.objectGuestPaths, objectGuestPaths);
      if (!existing.capeType && capeType) existing.capeType = capeType;
      if (existing.capeTypeCode === undefined && capeTypeCode !== undefined)
        existing.capeTypeCode = capeTypeCode;
      for (const h of digestKeys) factByDigest.set(h, existing);
      return;
    }
    if (facts.length >= MAX_LINEAGE_FACTS) {
      lineageNotCited += 1;
      return;
    }
    const fact: SampleAssociationFact = {
      ...(targetHashes ? { targetHashes } : {}),
      ...(targetName ? { targetName } : {}),
      objectHashes,
      ...(objectNames.length ? { objectNames } : {}),
      ...(objectGuestPaths.length ? { objectGuestPaths } : {}),
      reportedIn: [membership],
      ...(capeType ? { capeType } : {}),
      ...(capeTypeCode !== undefined ? { capeTypeCode } : {}),
      relationship: "listed-during-analysis-of",
    };
    facts.push(fact);
    for (const h of digestKeys) factByDigest.set(h, fact);
  }

  for (const d of asArray(getCI(report, "dropped"))) {
    if (!isObject(d)) continue;
    addHash(sink, getCI(d, "sha256"));
    addHash(sink, getCI(d, "md5"));
    for (const n of strList(getCI(d, "name"))) addFile(sink, n);
    collectLineage(d, "dropped");
  }
  for (const d of asArray(getPath(report, "CAPE.payloads"))) {
    if (!isObject(d)) continue;
    addHash(sink, getCI(d, "sha256"));
    addHash(sink, getCI(d, "md5"));
    for (const n of strList(getCI(d, "name"))) addFile(sink, n);
    collectLineage(d, "cape-payloads");
  }

  // Emitted whenever at least one dropped/payload entry was actually examined — even when EVERY
  // one of them turned out malformed, so that count is disclosed rather than silently lost
  // (design review M3: a report whose entries were all schema-drifted or hash-less previously
  // produced no sampleLineage block at all).
  if (facts.length > 0 || lineageMalformed > 0) {
    // A dedicated event, NEVER attached to the verdict/signature events above and carried through
    // its OWN separate aggregation pool by parseSandboxReport (see the `LINEAGE_AGGKEY_PREFIX`
    // split below) — the verdict/signature events sort by the sample's own malscore-derived
    // severity and can be capped out of a large batch import, silently losing the only copy of a
    // retained evidence relationship (design review H5). The FULL sha256 digest (never truncated —
    // design review H2: a truncated locator is a real aggregator-collision risk, not just a
    // cosmetic disambiguator, since it decides whether two reports' evidence gets merged) is the
    // report's own content fingerprint, reused as both the aggKey suffix and the canonical
    // evidence locator.
    const reportLocator = createHash("sha256").update(JSON.stringify(report)).digest("hex");
    out.push({
      timestamp: time,
      description:
        `${SANDBOX_PREFIX.capeLineage}${runTag} ${facts.length} object(s) listed in this report's own dropped/payload data${lineageMalformed ? `, ${lineageMalformed} with no valid hash` : ""}${lineageNotCited ? `, ${lineageNotCited} further object(s) not individually cited` : ""}`.slice(
          0,
          600,
        ),
      severity: "Medium",
      mitre: [],
      origin: "lab",
      aggKey: `${LINEAGE_AGGKEY_PREFIX}${reportLocator}`,
      sources: ["CAPEv2"],
      // Never the outer, loosely-validated `sha256`/`md5` variables (design review M1) — only the
      // regex-validated targetHashes, so a malformed target token can never masquerade as this
      // event's own hash identity for downstream correlation.
      ...(targetHashes?.sha256 ? { sha256: targetHashes.sha256 } : {}),
      ...(targetHashes?.md5 && !targetHashes.sha256 ? { md5: targetHashes.md5 } : {}),
      canonical: createCanonicalEvent({
        event: { category: "file", type: "sandbox-lineage", action: "list", outcome: "success" },
        time: { observed: time, normalized: time },
        evidence: { rawRecords: [{ source: "sandbox-cape-lineage", locator: reportLocator }] },
        producer: {
          importer: "sandbox-cape-lineage",
          parserVersion: "1",
          mappingVersion: "sandbox-cape-lineage-v1",
        },
        sampleLineage: {
          reportLocator,
          ...(runId ? { runId } : {}),
          facts,
          notCited: lineageNotCited,
          malformed: lineageMalformed,
          basis:
            "objects this SAME sandbox report listed together during one analysis — never a claim of direct production or descent, never inferred across separate reports, and never a claim about an incident endpoint",
        },
      }),
    });
  }
  // Network indicators.
  const net = getCI(report, "network");
  if (isObject(net)) {
    for (const h of asArray(getCI(net, "hosts"))) addAnyIp(sink, h);
    for (const d of asArray(getCI(net, "domains"))) {
      if (isObject(d)) {
        addDomain(sink, getCI(d, "domain"));
        addAnyIp(sink, getCI(d, "ip"));
      } else addDomain(sink, d);
    }
    for (const h of asArray(getCI(net, "http"))) {
      if (isObject(h)) {
        addDomain(sink, getCI(h, "host"));
        addUrl(sink, getCI(h, "uri"));
      }
    }
    for (const dns of asArray(getCI(net, "dns"))) {
      if (isObject(dns)) addDomain(sink, getCI(dns, "request"));
    }
  }
  const intel: LabIntelRecord | null = sha256
    ? {
        sha256,
        source: "CAPEv2",
        runId,
        verdict: malscore >= 7 ? "malicious" : malscore >= 4 ? "suspicious" : "unknown",
        score: malscore,
        family,
        signatures: sigNames.slice(0, 5),
        detonatedAt: time,
        importedAt: "",
      }
    : null;
  return { events: out, intel };
}

// ───────────────────────────── Falcon Sandbox ─────────────────────────────

function mapFalcon(
  report: Row,
  sink: Map<string, SiemIoc>,
): { events: MappedEvent[]; intel: LabIntelRecord | null } {
  const out: MappedEvent[] = [];
  const sha256 = str(getCI(report, "sha256"));
  const md5 = str(getCI(report, "md5"));
  const name = str(getCI(report, "submit_name")) || str(getCI(report, "file_name"));
  const verdict = str(getCI(report, "verdict"));
  const score = Number(getCI(report, "threat_score")) || 0;
  const family = str(getCI(report, "vx_family"));
  const time = normalizeTime(str(getCI(report, "analysis_start_time")));
  const runId = str(getCI(report, "job_id")) || str(getCI(report, "environment_id"));
  const runTag = runId ? ` [run ${runId}]` : "";
  const sigNames: string[] = [];
  const coverage = coverageNote(
    asArray(getCI(report, "signatures")).length,
    str(getCI(report, "analysis_time")),
    str(getCI(report, "error")),
  );

  if (sha256) addHash(sink, sha256);
  if (md5) addHash(sink, md5);
  if (name && /[\\/.]/.test(name)) addFile(sink, name);

  out.push({
    timestamp: time,
    description:
      `${SANDBOX_PREFIX.falconVerdict}${runTag}${coverage} score ${score}/100 — ${clipField(verdict) || "analysis"}${family ? ` (${clipField(family)})` : ""} — ${clipField(name) || sha256.slice(0, 16) || "sample"}`.slice(
        0,
        600,
      ),
    severity: falconVerdictSeverity(verdict, score),
    mitre: mitreFromText(flatStr(getCI(report, "mitre_attcks"))),
    origin: "lab",
    aggKey: boundedAggKey(`sandbox|falcon|sample|${sha256 || name}|${runId}`.toLowerCase()),
    sources: ["Falcon Sandbox"],
    ...(sha256 ? { sha256 } : {}),
    ...(md5 && !sha256 ? { md5 } : {}),
  });

  for (const s of asArray(getCI(report, "signatures"))) {
    if (!isObject(s)) continue;
    const sname = str(getCI(s, "name"));
    const sdesc = str(getCI(s, "description"));
    if (!sname && !sdesc) continue;
    if (sname) sigNames.push(sname);
    out.push({
      timestamp: time,
      description:
        `${SANDBOX_PREFIX.falconSignature}${runTag} ${sname || sdesc}${sname && sdesc ? ` — ${oneLine(sdesc).slice(0, 200)}` : ""}`.slice(
          0,
          600,
        ),
      severity: falconSigSeverity(str(getCI(s, "threat_level_human")), Number(getCI(s, "threat_level")) || 0),
      mitre: mitreFromText(str(getCI(s, "attck_id")), sname, sdesc),
      origin: "lab",
      aggKey: boundedAggKey(`sandbox|falcon|sig|${sname.toLowerCase()}|${sha256}|${runId}`),
      sources: ["Falcon Sandbox"],
      ...(sha256 ? { sha256 } : {}),
    });
  }

  for (const f of asArray(getCI(report, "extracted_files"))) {
    if (!isObject(f)) continue;
    addHash(sink, getCI(f, "sha256"));
    addHash(sink, getCI(f, "md5"));
    addFile(sink, getCI(f, "name"));
  }
  for (const p of asArray(getCI(report, "processes"))) {
    if (isObject(p)) {
      addHash(sink, getCI(p, "sha256"));
      addFile(sink, getCI(p, "normalized_path") || getCI(p, "name"));
    }
  }
  for (const h of [...asArray(getCI(report, "hosts")), ...asArray(getCI(report, "compromised_hosts"))])
    addAnyIp(sink, h);
  for (const d of asArray(getCI(report, "domains"))) addDomain(sink, d);
  const v = verdict.toLowerCase();
  const intel: LabIntelRecord | null = sha256
    ? {
        sha256,
        source: "Falcon Sandbox",
        runId,
        verdict: v === "malicious" ? "malicious" : v === "suspicious" ? "suspicious" : "unknown",
        score,
        family,
        signatures: sigNames.slice(0, 5),
        detonatedAt: time,
        importedAt: "",
      }
    : null;
  return { events: out, intel };
}

// ───────────────────────────── classification ─────────────────────────────

function isFalcon(r: Row): boolean {
  return (
    !!getCI(r, "verdict") &&
    (getCI(r, "threat_score") != null ||
      !!getCI(r, "environment_id") ||
      !!getCI(r, "vx_family") ||
      !!getCI(r, "mitre_attcks") ||
      !!getCI(r, "submit_name"))
  );
}
function isCape(r: Row): boolean {
  return (
    (!!getCI(r, "info") && (!!getCI(r, "signatures") || !!getCI(r, "target"))) ||
    !!getCI(r, "CAPE") ||
    getCI(r, "malscore") != null
  );
}

// ───────────────────────────── top-level parse ─────────────────────────────

// Which report mapper(s) ran, and how many reports matched neither (#1736). Codes only.
function recordSandboxMappers(
  debug: ImportDebugRecorder | undefined,
  total: number,
  matched: number,
  sawFalcon: boolean,
  sawCape: boolean,
): void {
  if (!debug) return;
  if (total > matched) debug.skipped("unknown_report_format", total - matched);
  if (sawFalcon) debug.fallback("falcon_mapper");
  if (sawCape) debug.fallback("cape_mapper");
}

export function parseSandboxReport(text: string, opts: SandboxImportOptions = {}): SandboxParseResult {
  const maxIocs = opts.maxIocs ?? 5000;
  let root: unknown;
  try {
    root = JSON.parse(text.trim());
  } catch {
    root = null;
    opts.debug?.skipped("unparseable_json");
  }
  const reports: Row[] = Array.isArray(root) ? root.filter(isObject) : isObject(root) ? [root] : [];
  const total = reports.length;
  if (Array.isArray(root) && root.length > total) opts.debug?.skipped("not_an_object", root.length - total);
  if (total === 0) {
    return {
      events: [],
      iocs: [],
      total: 0,
      kept: 0,
      dropped: 0,
      groups: 0,
      signatures: 0,
      format: "empty",
      labIntel: [],
    };
  }

  const iocSink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const intel: LabIntelRecord[] = [];
  let sawCape = false,
    sawFalcon = false,
    matched = 0;

  for (const r of reports) {
    if (isFalcon(r)) {
      const m = mapFalcon(r, iocSink);
      mapped.push(...m.events);
      if (m.intel) intel.push(m.intel);
      sawFalcon = true;
      matched++;
    } else if (isCape(r)) {
      const m = mapCape(r, iocSink);
      mapped.push(...m.events);
      if (m.intel) intel.push(m.intel);
      sawCape = true;
      matched++;
    }
  }
  recordSandboxMappers(opts.debug, total, matched, sawFalcon, sawCape);
  if (mapped.length === 0) {
    opts.debug?.counts({ total, kept: 0, dropped: total });
    return {
      events: [],
      iocs: [],
      total,
      kept: 0,
      dropped: total,
      groups: 0,
      signatures: 0,
      format: "empty",
      labIntel: [],
    };
  }

  const signatures = mapped.filter((e) => /signature:/.test(e.description)).length;

  // Lineage carriers are aggregated through their OWN separate pool (design review H1): the
  // verdict/signature pool sorts by the sample's own malscore/signature-derived severity and caps
  // at `maxEvents`, so a batch with enough higher-severity rows can push a fixed-Medium lineage
  // carrier out entirely. One report produces at most one lineage carrier, and its own aggKey
  // already carries the FULL report-content digest (never truncated, per H2), so this pool never
  // needs its own severity floor or a cap smaller than the report count.
  const lineageMapped = mapped.filter((e) => e.aggKey.startsWith(LINEAGE_AGGKEY_PREFIX));
  const otherMapped = mapped.filter((e) => !e.aggKey.startsWith(LINEAGE_AGGKEY_PREFIX));

  const { events: otherEvents, groups: otherGroups } = aggregateEvents(otherMapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
  });
  const { events: lineageEvents, groups: lineageGroups } = aggregateEvents(lineageMapped, {
    aggregate: opts.aggregate,
    maxEvents: Math.max(total, 1),
  });
  const events = [...otherEvents, ...lineageEvents];
  const groups = otherGroups + lineageGroups;

  opts.debug?.counts({ total, kept: events.length, dropped: Math.max(0, total - matched) });
  recordAggregation(opts.debug, otherMapped.length, otherGroups, otherEvents.length);
  recordAggregation(opts.debug, lineageMapped.length, lineageGroups, lineageEvents.length);
  const format = sawCape && sawFalcon ? "mixed" : sawCape ? "capev2" : sawFalcon ? "falcon" : "empty";
  return {
    events,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total,
    kept: events.length,
    dropped: Math.max(0, total - matched), // reports that matched neither format
    groups,
    signatures,
    format,
    labIntel: intel,
  };
}
