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
const PARENT_CMD_KEY = "ParentCommandLine=";
// A rendered subject field ends where the next " - Key=" begins, or at " @ host" / end of text.
const NEXT_FIELD = / - [A-Za-z]+=| @ /;

function hasTechnique(e: CandidateEvent, t: string): boolean {
  return e.mitreTechniques.some((m) => m === t || m.startsWith(`${t}.`));
}

/**
 * The web-server worker's command line as the Sysmon renderer wrote it. The LAST occurrence is read:
 * the parent's field is rendered after the child's command line, so text an attacker typed into the
 * child cannot place a "ParentCommandLine=" after the real one.
 */
export function renderedParentCommandLine(text: string | undefined): string {
  if (!text) return "";
  const at = text.lastIndexOf(PARENT_CMD_KEY);
  if (at === -1) return "";
  const rest = text.slice(at + PARENT_CMD_KEY.length);
  const end = rest.search(NEXT_FIELD);
  return (end === -1 ? rest : rest.slice(0, end)).trim();
}

function evidenceFields(e: CandidateEvent): Partial<Record<FingerprintField, string>> {
  const out: Partial<Record<FingerprintField, string>> = {};
  const parentExe = e.canonical?.process?.parent?.executable;
  if (parentExe) out.parentExecutable = parentExe;
  const parentCmd = renderedParentCommandLine(e.description) || renderedParentCommandLine(e.message);
  if (parentCmd) out.parentCommandLine = parentCmd;
  // Only a webshell-write row's path is the written file; on a process row it is the child image.
  if (hasTechnique(e, "T1505.003") && e.path) out.writtenPath = e.path;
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
      candidates: ranked.slice(0, MAX_CANDIDATES_PER_ROW),
      candidateTotal: ranked.length,
      ransomwareTotal: ranked.filter((c) => c.knownRansomware).length,
      collectStep: collectStepText(g.fp.label, g.host, firstSeen),
      taskTitle: `Collect ${g.fp.label} build and updates on ${g.host} (KEV entry-point check)`,
    });
  }
  return rows.sort((a, b) => a.host.localeCompare(b.host) || a.productLabel.localeCompare(b.productLabel));
}

/** The Playbook task description: the step, then the candidates it is meant to settle. */
export function kevEntryTaskDescription(row: KevEntryCandidateRow): string {
  const cves = row.candidates.map(
    (c) => `- ${c.cveID}${c.knownRansomware ? " (known ransomware use)" : ""} — ${c.vulnerabilityName}`,
  );
  const more =
    row.candidateTotal > row.candidates.length
      ? [`- … ${row.candidateTotal - row.candidates.length} more`]
      : [];
  return [
    row.collectStep,
    "",
    `${row.productLabel} KEV entries to check (unverified candidates inferred from the product, not a CVE match in the evidence):`,
    ...cves,
    ...more,
    "",
    `Evidence: ${row.evidence.map((e) => e.eventId).join(", ")}`,
  ].join("\n");
}
