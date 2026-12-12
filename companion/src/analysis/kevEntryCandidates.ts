// KEV entry-point candidates (#3598): exploitation-shaped behaviour + the product behind it → that
// product's CISA KEV entries, as an UNVERIFIED lead for the analyst to confirm by patch level.
//
// An event is exploitation-shaped when it carries T1190 (exploit public-facing application) or
// T1505.003 (web shell) — the tagger's web-server rules and Sigma/EDR rows write those techniques
// onto the event. The technique only SELECTS the event; the product is identified from the curated
// fingerprints in kevProductFingerprints.ts, read from the server's own process or the written file.
//
// Guardrails (do not loosen without the user):
//  • A candidate is a lead, never a KEV match. It is never fed to the AI, never counts as finding
//    corroboration (`kevLinked`) and never touches IOC risk — none of those read this module.
//  • KEV has no affected-version ranges, so patch status is always unverified.
//  • Callers pass forensic-timeline events only; the super-timeline is never read.
//
// PURE: no I/O.

import type { KevCatalog, KevEntry } from "./kev.js";
import {
  KEV_PRODUCT_FINGERPRINTS,
  type FingerprintField,
  type KevProductFingerprint,
} from "./kevProductFingerprints.js";
import type { ForensicEvent } from "./stateTypes.js";

type CandidateEvent = Pick<
  ForensicEvent,
  "id" | "timestamp" | "asset" | "mitreTechniques" | "path" | "description" | "message" | "canonical"
>;

export interface KevCandidateCve {
  cveID: string;
  vulnerabilityName: string;
  dateAdded: string;
  knownRansomware: boolean;
  /** CISA listed it after the first observed evidence; undefined when either date is unreadable. */
  listedAfterEvidence?: boolean;
}

export interface KevEntryEvidence {
  eventId: string;
  timestamp: string;
  field: FingerprintField;
  /** The matched value (an app pool argument, a path), clipped. */
  value: string;
}

export interface KevEntryCandidateRow {
  /** Stable per host + product: "HOST-A|ms-exchange". */
  id: string;
  host: string;
  productId: string;
  productLabel: string;
  firstSeen: string;
  evidence: KevEntryEvidence[];
  evidenceTotal: number;
  /** Every triggering event (capped high), for the note in each event's details. */
  noteEventIds: string[];
  candidates: KevCandidateCve[];
  candidateTotal: number;
  ransomwareTotal: number;
  /** The collection step that turns the lead into an answer. */
  collectStep: string;
  /** The Playbook task title for that step — also how an existing task is recognised. */
  taskTitle: string;
}

export const MAX_EVIDENCE_PER_ROW = 5;
export const MAX_CANDIDATES_PER_ROW = 8;
const VALUE_CAP = 160;
const EXPLOIT_TECHNIQUES = ["T1190", "T1505.003"] as const;
// A webshell-write row's path is the written file only when the record is a file CREATE — the same
// provenance the tagger's web-root rules require (a Sysmon 11 row, a USN FileCreate).
const FILE_CREATE = /\(EID 11\) - Image=|^UsnJrnl: [^\n]*\b(?:FileCreate|FILE_CREATE)\b/i;
/** Every triggering event id is kept for the per-event note, up to this many per row. */
export const MAX_NOTE_EVENTS_PER_ROW = 1000;

function hasTechnique(e: CandidateEvent, t: string): boolean {
  return e.mitreTechniques.some((m) => m === t || m.startsWith(`${t}.`));
}

function evidenceFields(e: CandidateEvent): Partial<Record<FingerprintField, string>> {
  const out: Partial<Record<FingerprintField, string>> = {};
  const parentExe = e.canonical?.process?.parent?.executable;
  if (parentExe) out.parentExecutable = parentExe;
  // Structured only (#3598 review): a command line rendered into text can be imitated by the child's
  // own arguments, so a row imported before the field existed simply offers no app-pool evidence.
  const parentCmd = e.canonical?.process?.parent?.commandLine;
  if (parentCmd) out.parentCommandLine = parentCmd;
  // Only a webshell-write CREATE row's path is the written file; on a process row it is the child.
  if (hasTechnique(e, "T1505.003") && e.path && FILE_CREATE.test(e.description)) out.writtenPath = e.path;
  return out;
}

function matchProduct(
  fields: Partial<Record<FingerprintField, string>>,
  fp: KevProductFingerprint,
): { field: FingerprintField; value: string } | undefined {
  for (const ev of fp.evidence) {
    const text = fields[ev.field];
    const m = text ? ev.pattern.exec(text) : null;
    if (m && text)
      return { field: ev.field, value: text.length > VALUE_CAP ? `${text.slice(0, VALUE_CAP - 1)}…` : text };
  }
  return undefined;
}

const isoDay = (s: string): string => (/^\d{4}-\d{2}-\d{2}/.test(s) ? s.slice(0, 10) : "");

function kevForProduct(fp: KevProductFingerprint, catalog: KevCatalog): KevEntry[] {
  const vendor = fp.kevVendor.toLowerCase();
  return [...catalog.values()].filter(
    (e) => e.vendorProject.trim().toLowerCase() === vendor && fp.kevProduct.test(e.product.trim()),
  );
}

function rankCandidates(entries: readonly KevEntry[], firstSeen: string): KevCandidateCve[] {
  const seenDay = isoDay(firstSeen);
  return entries
    .map((e) => {
      const added = isoDay(e.dateAdded);
      return {
        cveID: e.cveID,
        vulnerabilityName: e.vulnerabilityName,
        dateAdded: e.dateAdded,
        knownRansomware: e.knownRansomwareCampaignUse === "Known",
        ...(added && seenDay ? { listedAfterEvidence: added > seenDay } : {}),
      };
    })
    .sort(
      (a, b) =>
        Number(b.knownRansomware) - Number(a.knownRansomware) ||
        b.dateAdded.localeCompare(a.dateAdded) ||
        a.cveID.localeCompare(b.cveID),
    );
}

export function collectStepText(productLabel: string, host: string, firstSeen: string): string {
  const when = isoDay(firstSeen) ? ` as of ${isoDay(firstSeen)}` : " as of the incident";
  return `Collect the ${productLabel} build number and installed updates on ${host}${when}, and confirm which of these CVEs applied then.`;
}

interface Group {
  host: string;
  fp: KevProductFingerprint;
  evidence: KevEntryEvidence[];
}

function groupEvidence(
  events: readonly CandidateEvent[],
  resolveHost: (raw: string) => string,
): Map<string, Group> {
  const groups = new Map<string, Group>();
  for (const e of events) {
    if (!EXPLOIT_TECHNIQUES.some((t) => hasTechnique(e, t))) continue;
    const host = e.asset?.trim() ? resolveHost(e.asset.trim()) : "";
    if (!host) continue;
    const fields = evidenceFields(e);
    for (const fp of KEV_PRODUCT_FINGERPRINTS) {
      const hit = matchProduct(fields, fp);
      if (!hit) continue;
      const key = `${host}|${fp.id}`;
      const g = groups.get(key) ?? { host, fp, evidence: [] };
      g.evidence.push({ eventId: e.id, timestamp: e.timestamp, ...hit });
      groups.set(key, g);
    }
  }
  return groups;
}

/**
 * One row per host + product with exploitation-shaped evidence and at least one KEV entry for the
 * product. [] without a loaded catalog. Rows ordered by host, then product label.
 */
export function buildKevEntryCandidates(
  events: readonly CandidateEvent[],
  catalog: KevCatalog | undefined,
  opts: { resolveHost?: (raw: string) => string } = {},
): KevEntryCandidateRow[] {
  if (!catalog || catalog.size === 0) return [];
  const rows: KevEntryCandidateRow[] = [];
  for (const [id, g] of groupEvidence(events, opts.resolveHost ?? ((h) => h))) {
    const entries = kevForProduct(g.fp, catalog);
    if (!entries.length) continue;
    const evidence = [...g.evidence].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    const firstSeen = evidence[0].timestamp;
    const ranked = rankCandidates(entries, firstSeen);
    rows.push({
      id,
      host: g.host,
      productId: g.fp.id,
      productLabel: g.fp.label,
      firstSeen,
      evidence: evidence.slice(0, MAX_EVIDENCE_PER_ROW),
      evidenceTotal: evidence.length,
      noteEventIds: evidence.slice(0, MAX_NOTE_EVENTS_PER_ROW).map((e) => e.eventId),
      candidates: ranked.slice(0, MAX_CANDIDATES_PER_ROW),
      candidateTotal: ranked.length,
      ransomwareTotal: ranked.filter((c) => c.knownRansomware).length,
      collectStep: collectStepText(g.fp.label, g.host, firstSeen),
      taskTitle: `Collect ${g.fp.label} build and installed updates on ${g.host}`,
    });
  }
  return rows.sort((a, b) => a.host.localeCompare(b.host) || a.productLabel.localeCompare(b.productLabel));
}

/**
 * The Playbook task description. It names no CVE and no KEV candidate: a done or skipped task's
 * title reaches synthesis as prior work and its text reaches the Playbook hunt prompt, and the user
 * decided the AI does not see the candidates (#3598). The list stays in the panel.
 */
export function kevEntryTaskDescription(row: KevEntryCandidateRow): string {
  return [
    row.collectStep.replace(/, and confirm which of these CVEs applied then\.$/, "."),
    "",
    `Opened from the Possible Entry Points panel; the events that raised it: ${row.evidence.map((e) => e.eventId).join(", ")}.`,
  ].join("\n");
}
