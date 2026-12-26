// The structured record of which Sigma rules matched a row (#3613). PURE, with no imports.
//
// The import overlay (sigmaImportGrade.applySigmaMatches) writes it on the canonical producer beside
// the `sigma:` provenance token, on every row it checks: an empty list means "checked, nothing
// matched". It is what KEV matching trusts (kevEventCves.ts) — never the "Sigma rule: …" message
// lines, which a raw record's own text can imitate. It travels with the producer, so it always
// describes the row whose producer a merge kept.
//
// A row stored before #3613 has a token but no record: it keeps the old line reader until a Sigma
// re-grade writes the record (user decision on #3613).

/** One rule that matched the row, as the overlay graded it. */
export interface SigmaMatchEntry {
  id: string;
  title: string;
  level: string;
  /** The CVEs the rule is written for: its `cve.*` tags and any CVE named in its title. */
  cves: string[];
  /** This rule set the row's severity (not hunting-only, at or above the floor, not vetoed). */
  graded: boolean;
}

interface WithProducer {
  canonical?: { producer?: { sigmaMatches?: readonly SigmaMatchEntry[] } } | undefined;
}

/** The row's recorded matches; undefined for a row stored before the record existed. */
export function sigmaMatchRecordOf(e: WithProducer): readonly SigmaMatchEntry[] | undefined {
  return e.canonical?.producer?.sigmaMatches;
}

/** Two records say the same thing (order included: the overlay writes them highest level first). */
export function sameSigmaMatchRecord(
  a: readonly SigmaMatchEntry[] | undefined,
  b: readonly SigmaMatchEntry[] | undefined,
): boolean {
  if (!a || !b) return a === b;
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * The description head the overlay wrote for this record ("Sigma: <lead> (+N more) - "), or
 * undefined when no rule graded the row. Built from the record, never from message lines.
 */
export function sigmaHeadOf(
  record: readonly Pick<SigmaMatchEntry, "title" | "graded">[],
): string | undefined {
  const lead = record.find((m) => m.graded);
  if (!lead) return undefined;
  const more = record.length > 1 ? ` (+${record.length - 1} more)` : "";
  return `Sigma: ${lead.title}${more} - `;
}
