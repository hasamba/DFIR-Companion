// The import-time Sigma overlay (#2202): what a Sigma match does to an imported event.
//
// A match at or above the minimum level grades the event to the rule's level — never down, so a
// hand-graded High stays High. A match below it only TAGS: the severity is untouched, so an Info
// row stays Info, is demoted to the super-timeline like any other Info row, and never reaches the
// AI. Either way the rule's ATT&CK techniques join the event, the description leads with the rule,
// and the message records the rule's id, level, status, author, release and link — the DRL 1.1
// requires the author and a link on every match.
//
// The overlay rewrites the SAME event the importer's own tables graded, so a record both grade is
// one row. `sources` is deliberately untouched: a "Sigma" entry there would read as an independent
// tool corroborating the row, and it is the same record read twice.

import { worstSeverity, type Severity } from "./stateTypes.js";
import {
  matchSigmaRecord,
  SIGMA_LEVELS,
  type SigmaLevel,
  type SigmaRuleRef,
  type SigmaRuleSet,
} from "./sigmaRuleSet.js";
import type { MappedEvent } from "./siemImport.js";
import { clipKeepingClientHint } from "./awsClientHint.js";
import { extractCveIds } from "./kev.js";
import type { SigmaMatchEntry } from "./sigmaMatchRecord.js";
import { warnLine } from "../logging/serverLogger.js";

type Row = Record<string, unknown>;

/** The minimum level that raises severity until #2204 makes it a setting. */
export const DEFAULT_SIGMA_MIN_LEVEL: SigmaLevel = "high";

const LEVEL_SEVERITY: Record<SigmaLevel, Severity> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Info",
};

const rank = (level: SigmaLevel): number => SIGMA_LEVELS.indexOf(level);

/**
 * The rules and settings ONE import is graded with, taken once before parsing (#2204, Codex plan
 * review): installing a release or changing a setting mid-import can never mix two configurations
 * in one import, and the import's note is rendered from the same snapshot that graded it.
 */
export interface SigmaGradingSnapshot {
  ruleSet: SigmaRuleSet;
  minLevel: SigmaLevel;
  /**
   * `sigma:<release>:<content>:<statuses>:<min level>:<disabled>:<exclusions>[:<origin>=<release>=<statuses>…]`
   * — stamped on every graded event. The exclusions part (#2218) keeps imports graded under different
   * exclusions apart; one trailing part per extra rule source (#2499, Suzaku) keeps its own statuses.
   */
  token: string;
  /**
   * Rows each rule could not decide because a regex ran out of time on a long value, `"title" [id]`
   * → count (#3903). A fresh tally per snapshot, so per import; sigmaImportNote states it.
   */
  regexTimeouts?: Map<string, number>;
}

export interface SigmaImportGrader {
  /** The snapshot for the next import, or undefined while Sigma grading is switched off. */
  snapshot(): SigmaGradingSnapshot | undefined;
}

const tokenPart = (s: string): string => s.replace(/[^A-Za-z0-9._-]/g, "_") || "_";

export function sigmaProvenanceToken(set: SigmaRuleSet, minLevel: SigmaLevel): string {
  return [
    "sigma",
    tokenPart(set.release),
    set.contentSha,
    set.statuses.map(tokenPart).join("+") || "_",
    minLevel,
    set.disabledHash,
    set.exclusionsHash,
    ...set.origins.map((o) =>
      [
        tokenPart(o.name.toLowerCase()),
        tokenPart(o.release),
        o.statuses.map(tokenPart).join("+") || "_",
        ...(o.minLevel ? [o.minLevel] : []),
      ].join("="),
    ),
  ].join(":");
}

/** "SigmaHQ r2026-07-01", plus " + Suzaku suzaku-2026-11-01" for each extra rule source (#2499). */
export function sigmaSetLabel(set: Pick<SigmaRuleSet, "release" | "origins">): string {
  return [`SigmaHQ ${set.release}`, ...set.origins.map((o) => `${o.name} ${o.release}`)].join(" + ");
}

export function createSigmaImportGrader(
  set: SigmaRuleSet | (() => SigmaRuleSet),
  opts: { enabled?: () => boolean; minLevel?: () => SigmaLevel } = {},
): SigmaImportGrader {
  const ruleSet = typeof set === "function" ? set : () => set;
  return {
    snapshot() {
      if (opts.enabled && !opts.enabled()) return undefined;
      const current = ruleSet();
      const minLevel = opts.minLevel?.() ?? DEFAULT_SIGMA_MIN_LEVEL;
      return {
        ruleSet: current,
        minLevel,
        token: sigmaProvenanceToken(current, minLevel),
        regexTimeouts: new Map(),
      };
    },
  };
}

/** The rules that definitely match one raw record; [] without a snapshot (Sigma off). */
export function sigmaMatchesFor(
  snapshot: SigmaGradingSnapshot | undefined,
  sourceId: string,
  record: Row,
  onIncomplete?: (n: number) => void,
): SigmaRuleRef[] {
  if (!snapshot) return [];
  const { matches, incomplete, regexTimedOut } = matchSigmaRecord(snapshot.ruleSet, sourceId, record);
  if (incomplete) onIncomplete?.(incomplete);
  const tally = snapshot.regexTimeouts;
  if (tally)
    for (const r of regexTimedOut) {
      const label = `"${r.ref.title}" [${r.ref.id}]`;
      tally.set(label, (tally.get(label) ?? 0) + 1);
    }
  return matches.map((m) => m.ref);
}

/** The union of several match lists, first occurrence kept (replicas of one CloudTrail action). */
export function unionSigmaMatches(lists: readonly (readonly SigmaRuleRef[])[]): SigmaRuleRef[] {
  const seen = new Map<string, SigmaRuleRef>();
  for (const list of lists) for (const r of list) if (!seen.has(r.id)) seen.set(r.id, r);
  return [...seen.values()];
}

/**
 * The CVEs the rule is written for. A CVE named only in the title counts too, so every line that
 * offers a CVE records whether its own rule graded the row (Codex review: a sibling rule's grade
 * must not lend it weight).
 */
function ruleCves(r: SigmaRuleRef): string[] {
  return [...new Set([...(r.cves ?? []), ...extractCveIds(r.title)])];
}

/**
 * #3597: the CVEs the rule is written for, and whether THIS rule set the row's severity — KEV
 * matching (kevEventCves.ts) reads this segment back, and only a grading rule may corroborate.
 */
function cveSegment(r: SigmaRuleRef, graded: boolean): string {
  const ids = ruleCves(r);
  if (!ids.length) return "";
  return `, associated CVEs${graded ? "" : " (rule did not grade this row)"}: ${ids.join(", ")}`;
}

/** Rule metadata is free YAML text: a multi-line author or title must not break the line apart. */
const flat = (s: string): string => s.replace(/\s*[\r\n]+\s*/g, " ");

function messageLine(r: SigmaRuleRef, graded: boolean): string {
  const author = r.author ? `, author ${r.author}` : "";
  const modified = r.modified ? `, modified ${r.modified}` : "";
  const hunting = r.huntingOnly ? ", threat-hunting rule (labels only, never grades)" : "";
  return flat(
    `Sigma rule: ${r.title} [${r.id}] — level ${r.level}, status ${r.status}${cveSegment(r, graded)}${modified}${hunting}${author}, ${r.origin ?? "SigmaHQ"} ${r.release}, ${r.url}`,
  );
}

/** #2386: the head of the line that says why a matched rule did not set the severity. */
export const NOT_GRADED_NOTE = "Sigma note: not graded — ";

/**
 * #2386: why the lead rule only labels the row, in plain words ("tag only" was jargon). The lead is
 * the highest-level match, so its reason is the row's reason.
 */
function notGradedReason(lead: SigmaRuleRef, minLevel: SigmaLevel, vetoed: boolean): string {
  if (vetoed) return "this log source does not let Sigma raise this record's severity (see the note below)";
  if (lead.huntingOnly) return "a threat-hunting rule labels events but never sets their severity";
  if (lead.gradeFloor && lead.origin)
    return `${lead.origin} rules below the "${lead.gradeFloor}" level label events but do not set severity (Settings → Suzaku minimum level); any severity shown comes from the companion's other rules`;
  return `Sigma rules below the "${minLevel}" level label events but do not set severity (Settings → Sigma minimum level); any severity shown comes from the companion's other rules`;
}

/**
 * The event with the snapshot's provenance token on its canonical producer (once) and the record of
 * the rules that matched it (#3613) — replaced, never merged: it is the verdict of this check.
 */
function stamp(event: MappedEvent, token: string, record: readonly SigmaMatchEntry[]): MappedEvent {
  // An envelope without a producer (older stored data) has nowhere to record provenance.
  if (!event.canonical?.producer) return event;
  const versions = event.canonical.producer.ruleVersions ?? [];
  return {
    ...event,
    canonical: {
      ...event.canonical,
      producer: {
        ...event.canonical.producer,
        ruleVersions: versions.includes(token) ? versions : [...versions, token],
        sigmaMatches: [...record],
      },
    },
  };
}

const matchEntry = (r: SigmaRuleRef, graded: boolean): SigmaMatchEntry => ({
  id: r.id,
  title: r.title,
  level: r.level,
  cves: ruleCves(r),
  graded,
});

/** A log source's own say on which rules may raise a record's severity, and why not. */
export interface SigmaVeto {
  mayGrade: (ref: SigmaRuleRef) => boolean;
  note: string;
}

/**
 * The event graded by one snapshot: the provenance token is always stamped (the event WAS checked,
 * even when nothing matched), and the matches are applied. Never mutates.
 */
export function applySigmaMatches(
  event: MappedEvent,
  matches: readonly SigmaRuleRef[],
  snapshot: Pick<SigmaGradingSnapshot, "minLevel" | "token">,
  note?: string,
  /** A log source's own veto on raising severity for this record (#2203: unanswered web requests). */
  veto?: SigmaVeto,
): MappedEvent {
  if (matches.length === 0) return stamp(event, snapshot.token, []);
  const minLevel = snapshot.minLevel;
  const byLevel = [...matches].sort((a, b) => rank(b.level) - rank(a.level));
  // A threat-hunting rule is low-fidelity by design: it tags, it never grades (#2204).
  // A rule from a source with its own floor (#2499: Suzaku) raises only at or above that floor.
  const eligible = byLevel.filter((r) => !r.huntingOnly && rank(r.level) >= rank(r.gradeFloor ?? minLevel));
  const graded = veto ? eligible.filter(veto.mayGrade) : eligible;
  const vetoed = eligible.length > graded.length;
  const stamped = stamp(
    event,
    snapshot.token,
    byLevel.map((r) => matchEntry(r, graded.includes(r))),
  );
  const lead = graded[0] ?? byLevel[0];
  const more = matches.length > 1 ? ` (+${matches.length - 1} more)` : "";
  // Only a rule that set the severity names itself in the description (#2486): a head on a row the
  // rule did NOT grade read as "this row was not graded" on rows another rule had graded High. The
  // matched rules and the reason they did not grade stay in the message lines below.
  const head = graded.length ? `Sigma: ${lead.title}${more} - ` : "";
  const severity = graded.reduce((s, r) => worstSeverity(s, LEVEL_SEVERITY[r.level]), stamped.severity);
  const mitre = [...stamped.mitre];
  for (const t of matches.flatMap((r) => r.mitre)) if (!mitre.includes(t)) mitre.push(t);
  const lines = [
    ...byLevel.map((r) => messageLine(r, graded.includes(r))),
    ...(graded.length ? [] : [`${NOT_GRADED_NOTE}${notGradedReason(lead, minLevel, vetoed)}`]),
    ...(note ? [`Sigma note: ${note}`] : []),
    ...(vetoed && veto ? [`Sigma note: ${veto.note}`] : []),
  ];
  return {
    ...stamped,
    severity,
    mitre,
    description: head ? clipKeepingClientHint(`${head}${stamped.description}`, 600) : stamped.description,
    message: [stamped.message, ...lines].filter(Boolean).join("\n"),
    aggKey: `${stamped.aggKey}|sigma:${matches
      .map((r) => r.id)
      .sort()
      .join(",")}`,
  };
}

/**
 * One raw record that became several rows (an Entra audit record yields one row per atomic change):
 * the verdict is about the whole record, so it goes on the FIRST row only, with a note saying so —
 * never stamped on every sibling, which would label unrelated changes and inflate High rows.
 */
export function applySigmaToRecordRows(
  rows: readonly MappedEvent[],
  matches: readonly SigmaRuleRef[],
  snapshot: Pick<SigmaGradingSnapshot, "minLevel" | "token">,
  veto?: SigmaVeto,
): MappedEvent[] {
  if (rows.length === 0) return [];
  const stamped = rows.map((r) => applySigmaMatches(r, [], snapshot));
  if (matches.length === 0) return stamped;
  const note =
    rows.length > 1
      ? `the rule matched the whole audit record, which produced ${rows.length} timeline rows; it is shown on the first`
      : undefined;
  return [applySigmaMatches(stamped[0], matches, snapshot, note, veto), ...stamped.slice(1)];
}

/** Most slow rules named in one import note; the rest are counted. */
const MAX_SLOW_RULES_NAMED = 5;

/**
 * #3903: one sentence per Sigma rule whose regex ran out of time on long values in this import —
 * those rows were not graded by it. Each is also written to the server log, once per import.
 */
function sigmaRegexTimeoutNote(snapshot: SigmaGradingSnapshot): string {
  const slow = [...(snapshot.regexTimeouts ?? new Map<string, number>())];
  if (!slow.length) return "";
  const lines = slow.map(
    ([label, n]) =>
      `Sigma rule ${label} stopped on ${n} long value(s) (regex too slow) — those rows were not graded by it`,
  );
  for (const line of lines) warnLine(`[sigma] ${line}`); // the import builds its note once
  const more =
    lines.length > MAX_SLOW_RULES_NAMED ? `; ${lines.length - MAX_SLOW_RULES_NAMED} more such rule(s)` : "";
  return `; ${lines.slice(0, MAX_SLOW_RULES_NAMED).join("; ")}${more}`;
}

/** The import-note sentence for one snapshot, e.g. "; Sigma: SigmaHQ r2026-07-01 …, 3 row(s) matched". */
export function sigmaImportNote(snapshot: SigmaGradingSnapshot | undefined, rowsMatched = 0): string {
  if (!snapshot) return "";
  const set = snapshot.ruleSet;
  // Each extra source (#2499, Suzaku) names its own release, statuses and severity floor.
  const extra = set.origins
    .map(
      (o) =>
        `; ${o.name} ${o.release}, statuses ${o.statuses.join(", ")}, raises at ${o.minLevel ?? snapshot.minLevel} and above`,
    )
    .join("");
  return (
    `; Sigma: SigmaHQ ${set.release} (content ${set.contentSha}), statuses ${set.statuses.join(", ")}, ` +
    `raises at ${snapshot.minLevel} and above${extra}, disabled list ${set.disabledHash}, ` +
    `exclusions ${set.exclusionsHash}, ${rowsMatched} row(s) matched` +
    sigmaRegexTimeoutNote(snapshot)
  );
}
