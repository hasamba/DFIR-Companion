// Analyst-reported hunt runs (#3222) — the PURE core of the "Ran it" control on every hunt card and of
// the Run in Falcon completion. Both land in the same hunt-outcome ledger as an in-app Velociraptor
// deploy (huntOutcomes.ts), keyed by the query's fingerprint, so a SIEM hunt that came back empty
// counts as much as a deployed one: suggestions skip it, the PRIOR HUNTS block names it, and a miss
// moves hypothesis exhaustion. I/O-free; routes/huntRunReport.ts stamps the time and saves.
//
// One ledger row per (language, query): id `run:<language>:<fingerprint>`. A second report of the same
// query replaces the first (a misclick is corrected, never counted twice) and keeps the first time, so
// a correction never moves a miss past a hypothesis reset. A Falcon completion never downgrades a hit;
// an analyst report always wins, because it is the correction.

import {
  HUNT_OUTCOME_MAX_DEFAULT,
  normalizeVql,
  summarizeResult,
  vqlFingerprint,
  type HuntCoverage,
  type HuntOutcome,
  type HuntOutcomeSource,
  type HuntOutcomeVia,
} from "./huntOutcomes.js";

/** The fields of a finished search this module reads (structurally siemSearch.ts's SiemSearchOutcome). */
export interface FinishedSearch {
  rows: number;
  events: number;
  added?: number;
  truncated: boolean;
  timedOut: boolean;
  error?: string;
  failed?: string;
}

/** What the analyst picked. "ran" is the Falcon path only: rows came back that only a person can judge. */
export type HuntRunOutcome = "found" | "nothing" | "not-run" | "ran";
export type HuntReportOutcome = Exclude<HuntRunOutcome, "ran">;

export interface HuntRunInput {
  source: HuntOutcomeSource;
  language: string; // "vql" or a copy-ready hunt language (huntLanguage.ts) — checked by the parser
  title: string;
  query: string;
  mitreTechniques: string[];
  outcome: HuntRunOutcome;
  via: HuntOutcomeVia;
  at: string; // ISO — the caller stamps it
  coverage?: HuntCoverage;
  relatedHypothesisId?: string;
  resultRows?: number; // Falcon: rows the search returned
  addedEvents?: number; // Falcon: events new to the case
}

export const HUNT_REPORT_QUERY_MAX = 20_000; // the same cap as an AI-written query (#3207)
const TITLE_MAX = 200;
const PREVIEW_MAX = 300;
const DEFAULT_TITLE = "Analyst-run hunt";
const REPORT_OUTCOMES: readonly HuntReportOutcome[] = ["found", "nothing", "not-run"];
const REPORT_SOURCES: readonly HuntOutcomeSource[] = ["fleet", "playbook", "technique"];
const TECHNIQUE_RE = /^T\d{4}(?:\.\d{3})?$/;

const oneLine = (v: unknown): string => (typeof v === "string" ? v.replace(/\s+/g, " ").trim() : "");

/** Only ATT&CK-shaped ids, deduplicated, at most 20 — they reach the hunt prompts. */
export function cleanTechniques(v: unknown): string[] {
  const list: unknown[] = Array.isArray(v) ? v : typeof v === "string" ? v.split(",") : [];
  const ids = list.map((t) => String(t).trim().toUpperCase()).filter((t) => TECHNIQUE_RE.test(t));
  return [...new Set(ids)].slice(0, 20);
}

export type HuntReportParse =
  | { ok: true; input: Omit<HuntRunInput, "via" | "at"> & { outcome: HuntReportOutcome } }
  | { ok: false; error: string };

/**
 * The body of POST /cases/:id/hunt-outcomes/report, checked once. Pure. `languages` is the allowed
 * list (huntLanguage.ts HUNT_LANGUAGES), passed in because that module sits in a higher layer.
 */
export function parseHuntReportBody(raw: unknown, languages: readonly string[]): HuntReportParse {
  const body = (raw ?? {}) as Record<string, unknown>;
  const query = typeof body.query === "string" ? body.query.trim() : "";
  if (!query) return { ok: false, error: "query is required" };
  if (query.length > HUNT_REPORT_QUERY_MAX)
    return { ok: false, error: `the query is longer than ${HUNT_REPORT_QUERY_MAX} characters` };
  const outcome = REPORT_OUTCOMES.find((o) => o === body.outcome);
  if (!outcome) return { ok: false, error: "outcome must be found, nothing or not-run" };
  const rawLanguage = body.language === undefined || body.language === "" ? "vql" : body.language;
  const language = languages.find((l) => l === rawLanguage);
  if (!language) return { ok: false, error: "unknown query language" };
  const source = REPORT_SOURCES.find((s) => s === body.source) ?? "fleet";
  // #803: only VQL can read live state; an empty snapshot is never a miss and never tied to a hypothesis.
  const coverage: HuntCoverage | undefined =
    language === "vql" && body.coverage === "snapshot" ? "snapshot" : undefined;
  const hyp = oneLine(body.relatedHypothesisId);
  return {
    ok: true,
    input: {
      source,
      language,
      title: oneLine(body.title).slice(0, TITLE_MAX) || DEFAULT_TITLE,
      query,
      mitreTechniques: cleanTechniques(body.mitreTechniques),
      outcome,
      ...(coverage ? { coverage } : {}),
      ...(hyp && !coverage ? { relatedHypothesisId: hyp.slice(0, 100) } : {}),
    },
  };
}

/** The ledger id of a non-deploy run of `query` in `language`. */
export function runId(language: string, query: string): string {
  return `run:${language}:${vqlFingerprint(query)}`;
}

/**
 * #3309: the key a reported run is remembered by in the uncapped reported-run set
 * (huntReportedRunStore.ts): its language plus the query's fingerprint ("" for an empty query).
 */
export function reportedRunKey(language: string, query: string): string {
  const fp = vqlFingerprint(query);
  return fp ? `${language}:${fp}` : "";
}

/** True when this VQL already has an in-app Velociraptor deploy row — its outcome comes from collecting. */
export function hasInAppDeploy(outcomes: readonly HuntOutcome[], language: string, query: string): boolean {
  if (language !== "vql") return false;
  const fp = vqlFingerprint(query);
  return !!fp && outcomes.some((o) => !o.via && o.vqlFingerprint === fp);
}

const count = (n: number | undefined): number => Math.max(0, Math.floor(Number(n) || 0));

function resultFields(input: HuntRunInput): Partial<HuntOutcome> {
  if (input.outcome === "not-run") return { status: "not-run", collectedAt: input.at };
  const rows = count(input.resultRows);
  const added = count(input.addedEvents);
  const counted = input.resultRows !== undefined ? { resultRows: rows, addedEvents: added } : {};
  if (input.outcome === "ran")
    return {
      status: "deployed",
      ...counted,
      resultSummary: `${summarizeResult(rows, added, 0)} — outcome not marked yet`,
    };
  const found = input.outcome === "found";
  const summary =
    input.via === "falcon-run" && (rows || added)
      ? summarizeResult(rows, added, 0)
      : `analyst reported: ${found ? "found something" : "found nothing"}`;
  return {
    status: "collected",
    foundEvidence: found,
    ...counted,
    resultSummary: summary,
    collectedAt: input.at,
  };
}

/**
 * A Falcon completion never overrides the analyst's own answer for the query (it may be a search started
 * before the correction), and never turns a recorded hit into anything else.
 */
function keepsPrevious(prev: HuntOutcome | undefined, input: HuntRunInput): boolean {
  if (input.via !== "falcon-run" || !prev) return false;
  if (prev.via === "report") return true;
  return prev.status === "collected" && prev.foundEvidence === true && input.outcome !== "found";
}

/** Record (or correct) one run, newest first, capped. Pure: returns a new array. */
export function recordHuntRun(
  outcomes: readonly HuntOutcome[],
  input: HuntRunInput,
  max: number = HUNT_OUTCOME_MAX_DEFAULT,
): HuntOutcome[] {
  const id = runId(input.language, input.query);
  const prev = outcomes.find((o) => o.id === id);
  if (keepsPrevious(prev, input)) return [...outcomes];
  const entry: HuntOutcome = {
    id,
    source: input.source,
    title: oneLine(input.title).slice(0, TITLE_MAX) || DEFAULT_TITLE,
    vqlFingerprint: vqlFingerprint(input.query),
    vqlPreview: normalizeVql(input.query).slice(0, PREVIEW_MAX),
    mitreTechniques: cleanTechniques(input.mitreTechniques),
    deployedAt: prev?.deployedAt ?? input.at,
    via: input.via,
    language: input.language,
    ...(input.coverage === "snapshot" ? { coverage: "snapshot" as const } : {}),
    ...(input.relatedHypothesisId ? { relatedHypothesisId: input.relatedHypothesisId } : {}),
    status: "deployed",
    ...resultFields(input),
  };
  const cap = Number.isFinite(max) && max > 0 ? Math.floor(max) : HUNT_OUTCOME_MAX_DEFAULT;
  return [entry, ...outcomes.filter((o) => o.id !== id)].slice(0, cap);
}

/**
 * What a finished Run in Falcon search says about the hunt. Conservative: a miss only for a complete,
 * empty result; rows that are not Falcon events (an aggregate or table) are left for the analyst.
 */
export function falconRunOutcome(o: FinishedSearch): HuntRunOutcome {
  if (o.failed) return "not-run";
  if (o.rows > 0) return o.events > 0 ? "found" : "ran";
  if (o.truncated || o.timedOut || o.error) return "not-run";
  return "nothing";
}
