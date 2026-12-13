// The CVE ids one forensic-timeline event offers to CISA KEV matching (#3597).
//
// A Sigma rule written for one vulnerability carries it as a `cve.YYYY-NNNN` tag, which the import
// overlay (sigmaImportGrade.applySigmaMatches) writes onto the rule's message line as
// "associated CVEs: …". Those ids are read back here — but ONLY from lines the overlay itself wrote:
// the row must carry a Sigma provenance token (stamped by the overlay and the re-grade, never by an
// importer from record content) and the line must sit in the trailing block of Sigma lines, which is
// where the overlay always appends them. A Sigma-looking line inside raw record text (a script block,
// a request) is read as plain text, exactly as before.
//
// #3613: that token is stamped on every row the overlay CHECKED, matched or not, so a raw line shaped
// like a rule line could pass. A row graded since then carries the structured record of the rules
// that matched (sigmaMatchRecord.ts) and is read from that alone; message lines are never trusted on
// it. A row stored before the record keeps the line reader until a Sigma re-grade writes the record.
//
// Two readers, because the decision in #3597 separates them:
//  • display (synthesis KEV digest, report §4.5.1): the description, plus every trusted Sigma CVE.
//  • corroboration (finding grounding's `kevLinked`): the literal text as before, but a Sigma CVE
//    counts only when its rule GRADED the row at high/critical — a label-only, hunting-only or
//    lower-level rule is a lead, not an independent confirmation, and its CVE in the description head
//    does not sneak in either.
//
// PURE: no I/O. The super-timeline is never read — callers pass forensic-timeline events only.

import { extractCveIds } from "./kev.js";
import { splitSigmaOverlay } from "./sigmaOverlay.js";
import { sigmaHeadOf, sigmaMatchRecordOf, type SigmaMatchEntry } from "./sigmaMatchRecord.js";
import type { ForensicEvent } from "./stateTypes.js";

type CveEvent = Pick<ForensicEvent, "description" | "message" | "canonical">;

export interface SigmaCveHit {
  cve: string;
  ruleId: string;
  title: string;
  level: string;
  /** The rule graded this row at high/critical, so the CVE may count as corroboration. */
  corroborates: boolean;
}

const SIGMA_LINE = /^Sigma (?:rule|note): /;
const RULE_LINE = /^Sigma rule: (.*) \[([^\]\s]+)\] — level (\w+)(.*)$/;
const CVE_SEGMENT =
  /, associated CVEs( \(rule did not grade this row\))?: (CVE-\d{4}-\d{4,}(?:, CVE-\d{4}-\d{4,})*)/;
const HUNTING_MARK = ", threat-hunting rule (";
const NOT_GRADED_LINE = "Sigma note: not graded — ";
const CORROBORATING_LEVELS = new Set(["high", "critical"]);
const SIGMA_TOKEN_PREFIX = "sigma:";

function sigmaStamped(e: CveEvent): boolean {
  return (e.canonical?.producer?.ruleVersions ?? []).some((v) => v.startsWith(SIGMA_TOKEN_PREFIX));
}

/** The message split into the record's own text and the trailing Sigma block the overlay appended. */
function trailingSigmaBlock(message: string | undefined): { rest: string; block: string[] } {
  const lines = (message ?? "").split("\n");
  let start = lines.length;
  while (start > 0 && SIGMA_LINE.test(lines[start - 1])) start--;
  return { rest: lines.slice(0, start).join("\n"), block: lines.slice(start) };
}

function hitsOfLine(line: string, noneGraded: boolean): SigmaCveHit[] {
  const m = RULE_LINE.exec(line);
  if (!m) return [];
  const [, title, ruleId, level, rest] = m;
  const seg = CVE_SEGMENT.exec(rest);
  // A line without the segment predates #3597 (or its rule has no cve tags): its title CVEs are read,
  // and whether it graded is judged the old way — by level, hunting mark and the row's not-graded note.
  const graded = seg ? !seg[1] : !noneGraded && !rest.includes(HUNTING_MARK);
  const corroborates = graded && CORROBORATING_LEVELS.has(level.toLowerCase());
  const ids = [...extractCveIds(title), ...(seg ? seg[2].split(", ") : [])];
  return [...new Set(ids)].map((cve) => ({ cve, ruleId, title, level, corroborates }));
}

function hitsOfEntry(m: SigmaMatchEntry): SigmaCveHit[] {
  const corroborates = m.graded && CORROBORATING_LEVELS.has(m.level.toLowerCase());
  return [...new Set(m.cves)].map((cve) => ({
    cve,
    ruleId: m.id,
    title: m.title,
    level: m.level,
    corroborates,
  }));
}

/** Every CVE the overlay recorded for this row's matched rules; [] for a row it never stamped. */
export function sigmaCveHits(e: CveEvent): SigmaCveHit[] {
  if (!sigmaStamped(e)) return [];
  const record = sigmaMatchRecordOf(e);
  if (record) return record.flatMap(hitsOfEntry);
  const { block } = trailingSigmaBlock(e.message);
  const noneGraded = block.some((l) => l.startsWith(NOT_GRADED_LINE));
  return block.flatMap((l) => hitsOfLine(l, noneGraded));
}

/** CVE ids to SHOW against KEV: the description as before, plus every trusted Sigma CVE. */
export function eventCveIdsForDisplay(e: CveEvent): string[] {
  return [...new Set([...extractCveIds(e.description), ...sigmaCveHits(e).map((h) => h.cve)])];
}

/**
 * CVE ids that may CORROBORATE a finding: the literal description and message as before — minus the
 * overlay's own head and lines on a stamped row — plus the Sigma CVEs whose rule graded high/critical.
 */
export function eventCveIdsForCorroboration(e: CveEvent): string[] {
  if (!sigmaStamped(e)) {
    return [...new Set([...extractCveIds(e.description), ...extractCveIds(e.message ?? "")])];
  }
  // A Sigma-looking line outside the trailing block (overlay text the block parse could not place)
  // never falls through to the literal scan, where its not-graded mark would be lost.
  const rest = trailingSigmaBlock(e.message)
    .rest.split("\n")
    .filter((l) => !SIGMA_LINE.test(l))
    .join("\n");
  const record = sigmaMatchRecordOf(e);
  // A recorded row's head comes from the record: Sigma-shaped raw text cannot change what is stripped.
  const head = record && sigmaHeadOf(record);
  const base = record
    ? head && e.description.startsWith(head)
      ? e.description.slice(head.length)
      : e.description
    : splitSigmaOverlay(e.description, e.message).description;
  const sigma = sigmaCveHits(e)
    .filter((h) => h.corroborates)
    .map((h) => h.cve);
  return [...new Set([...extractCveIds(base), ...extractCveIds(rest), ...sigma])];
}

/** CVE → the titles of the Sigma rules that associated it in these events, first-seen order. */
export function sigmaKevRuleTitles(events: readonly CveEvent[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const e of events) {
    for (const h of sigmaCveHits(e)) {
      const titles = out.get(h.cve) ?? [];
      if (!titles.includes(h.title)) out.set(h.cve, [...titles, h.title]);
    }
  }
  return out;
}
