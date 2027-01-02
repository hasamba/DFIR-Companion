// Batched deep pass (spec 2026-07-21-batched-deep-pass-design.md) — PURE core.
//
// Normal synthesis shows the model one prompt's worth of events. Row count scales with hosts, so a
// real multi-host engagement leaves most graded detections unread: measured after grouping, a 12-host
// case needs 5 prompts and a 14-host case 13. This module supports an analyst-triggered pass that
// reads them ALL, in as many batches as required.
//
// The contract that makes batching safe: a batch returns OBSERVATIONS — factual pointers at specific
// event ids — never findings, severities or narrative. Handed a slice of mostly-benign activity and
// asked for "the attack story", the model fabricates one (halcyon and fairhaven both did); running
// that prompt 13 times would produce 13 confident, conflicting stories. Observations cannot conflict
// that way, and exactly one final synthesis call draws conclusions.
//
// Everything here is pure and deterministic: no I/O, no AI, no state mutation.

import { promptLine } from "./promptLine.js";
import type { ForensicEvent, Severity } from "./stateTypes.js";
import type { SynthesisCoverage } from "./synthMeta.js";
import { z } from "zod";
import { SEVERITY_RANK } from "./stateTypes.js";
import { applySeverityFloor } from "./severityFloor.js";
import {
  collapseForPrompt,
  groupEnvOptions,
  promptCandidates,
  renderRowSuffix,
  type DetectionGroup,
} from "./synthGroup.js";
import { estimateTokens, SHOWN_CHARS_PER_TOKEN, shownTokens } from "./promptBudget.js";
import { byEventTime } from "./forensicSort.js";
import { fenceEvidence } from "./ai/evidenceRule.js";
import { renderDeepPassBody } from "./ai/eventLine.js";

// Refuse rather than silently start a very expensive job. The analyst is told which floor would fit.
export const DEFAULT_MAX_BATCHES = 30;

// Floors the preview offers, most severe first. Info is never a floor: Info events are excluded from
// AI prompts entirely (see synthGroup.promptCandidates), so offering it would promise events that
// would then be dropped.
export const FLOOR_CHOICES: readonly Severity[] = ["Critical", "High", "Medium", "Low"];

export interface FloorOption {
  floor: Severity;
  events: number; // graded events at or above this floor
  rows: number; // prompt rows after detection-burst grouping
  batches: number; // how many AI calls the batching stage would make
  // Input of the batch reads: rows (sampled on a big floor) plus the per-batch overhead. The final
  // synthesis and any condense calls are not in it.
  estimatedInputTokens: number;
}

export interface PreviewOptions {
  cap?: number; // rows per batch; defaults to the synthesis event cap
  env?: NodeJS.ProcessEnv;
  batchOverheadTokens?: number; // system prompt and fence, sent once with every batch
}

// Rows of a floor that are rendered to measure it. Rendering all of them takes 8-39 s on a large
// case (#4422); this keeps the preview at a bounded cost.
const ESTIMATE_SAMPLE_ROWS = 200;

// A fast figure that only weights the rows against each other; the sample sets the scale.
function cheapRowTokens(e: ForensicEvent): number {
  return shownTokens(`[${e.id}] ${e.timestamp} [${e.severity}] ${e.description.slice(0, 240)}`) + 30;
}

/**
 * Tokens of a floor's rows as the deep pass sends them. Exact up to ESTIMATE_SAMPLE_ROWS rows; above
 * that, evenly spaced rows (the same ones on every call) correct the cheap sum of all rows.
 * `bodyLengths` reuses rows across floors and must not outlive one preview: a row's text can change.
 */
function estimateRowTokens(
  rows: readonly ForensicEvent[],
  groups: ReadonlyMap<string, DetectionGroup>,
  bodyLengths: Map<string, number>,
): number {
  const sentTokens = (e: ForensicEvent): number => {
    const body = bodyLengths.get(e.id) ?? renderDeepPassBody(e).length;
    bodyLengths.set(e.id, body);
    return Math.ceil((body + renderRowSuffix(e, groups.get(e.id)).length) / SHOWN_CHARS_PER_TOKEN);
  };
  const total = (list: readonly ForensicEvent[], measure: (e: ForensicEvent) => number): number =>
    list.reduce((sum, e) => sum + measure(e), 0);
  if (rows.length <= ESTIMATE_SAMPLE_ROWS) return total(rows, sentTokens);
  const sample = Array.from(
    { length: ESTIMATE_SAMPLE_ROWS },
    (_, i) => rows[Math.floor((i * rows.length) / ESTIMATE_SAMPLE_ROWS)],
  );
  return Math.round(
    (total(rows, cheapRowTokens) * total(sample, sentTokens)) / total(sample, cheapRowTokens),
  );
}

/**
 * Volume at every floor, so the analyst chooses against real numbers instead of guessing. Info events
 * are excluded first (they never reach a prompt), then the shared severityFloor gate is applied, then
 * grouping — the same sequence the run itself uses, so the preview cannot promise what the run will
 * not deliver.
 */
export function previewFloors(events: readonly ForensicEvent[], opts: PreviewOptions = {}): FloorOption[] {
  const env = opts.env ?? process.env;
  const cap = Math.max(1, Math.floor(opts.cap ?? 0)) || 1;
  const graded = promptCandidates(events, env); // drops Info unless explicitly re-enabled
  const bodyLengths = new Map<string, number>();
  return FLOOR_CHOICES.map((floor) => {
    const kept = applySeverityFloor([...graded], floor);
    const { events: rows, groupById } = collapseForPrompt(kept, groupEnvOptions(env));
    const batches = Math.ceil(rows.length / cap);
    return {
      floor,
      events: kept.length,
      rows: rows.length,
      batches,
      estimatedInputTokens:
        estimateRowTokens(rows, groupById, bodyLengths) + batches * (opts.batchOverheadTokens ?? 0),
    };
  });
}

/**
 * Whether a deep pass can read anything the last synthesis did not (#1457). Ordinary synthesis
 * already reads every graded event on a small case; a deep pass then re-reads the same rows — or
 * fewer, at a Critical+/High+ floor — and spends AI calls for nothing. The analyst is told before
 * choosing a floor, from the coverage audit (#62) synthesis records, not from a guess.
 *
 *  - `unknown`     no synthesis has recorded a coverage audit yet.
 *  - `stale`       the timeline changed since that synthesis (an import landed), so the audit no
 *                  longer describes this case; synthesis should run again before deciding.
 *  - `nothing-new` synthesis dropped nothing for the size limit — every floor reads a subset of what
 *                  it already saw. Info exclusions are not counted: Info never reaches a deep pass.
 *  - `gains`       the size limit cut `unread` events from the prompt; a deep pass at Low+ reads them.
 */
export type DeepPassWorth =
  | { verdict: "unknown" }
  | { verdict: "stale"; at: string; eventsThen: number; eventsNow: number }
  | { verdict: "nothing-new"; at: string; considered: number }
  | { verdict: "gains"; at: string; unread: number };

export function judgeDeepPassWorth(
  coverage: SynthesisCoverage | null | undefined,
  lastSynthesizedAt: string,
  timelineEventsNow: number,
): DeepPassWorth {
  if (!coverage || !lastSynthesizedAt) return { verdict: "unknown" };
  const at = lastSynthesizedAt;
  // inWindow + omittedScope is the whole forensic timeline as synthesis saw it (buildSynthesisCoverage).
  const eventsThen = coverage.inWindow + coverage.omittedScope;
  if (eventsThen !== timelineEventsNow)
    return { verdict: "stale", at, eventsThen, eventsNow: timelineEventsNow };
  if (coverage.omittedBudget > 0) return { verdict: "gains", at, unread: coverage.omittedBudget };
  return { verdict: "nothing-new", at, considered: coverage.considered };
}

/**
 * Split prompt rows into chronological batches of at most `cap`. Chronological on purpose: a batch is
 * then a contiguous window of the case, which reads coherently, rather than an arbitrary scatter.
 * A batch boundary can still cut an attack chain in half — accepted, because batches only report
 * observations and the final synthesis reassembles them.
 */
export function planBatches(rows: readonly ForensicEvent[], cap: number): ForensicEvent[][] {
  if (!rows.length) return [];
  const size = Math.max(1, Math.floor(cap) || 1);
  const sorted = [...rows].sort(byEventTime);
  const out: ForensicEvent[][] = [];
  for (let i = 0; i < sorted.length; i += size) out.push(sorted.slice(i, i + size));
  return out;
}

/** Floors that would keep the run at or under `maxBatches`, most severe first. */
export function floorsWithinBudget(options: readonly FloorOption[], maxBatches: number): Severity[] {
  return options.filter((o) => o.batches > 0 && o.batches <= maxBatches).map((o) => o.floor);
}

// How many observations one batch may contribute. Bounds the final digest by construction:
// maxBatches × this is the worst case the reduce step ever has to read.
export const OBSERVATION_CAP_PER_BATCH = 15;

const SUMMARY_MAX = 300;
const WHY_MAX = 300;
const HOSTS_MAX = 8;
const EVENT_IDS_MAX = 12;

/**
 * One factual pointer at specific events. Deliberately carries NO severity, title, confidence or
 * MITRE field: a batch sees a slice of the case and must not be able to render a verdict on it.
 * The final synthesis is the only place conclusions are drawn.
 */
export interface Observation {
  summary: string;
  whyItMatters: string;
  eventIds: string[];
  hosts?: string[];
  firstSeen?: string;
  lastSeen?: string;
}

export interface DeepPassCheckpoint {
  nextBatch: number;
  totalBatches: number;
  floor: Severity;
  selectionHash: string;
  observations: Observation[];
  batchesFailed: number;
}

export const deepPassCheckpointSchema: z.ZodType<DeepPassCheckpoint> = z.object({
  nextBatch: z.number().int().nonnegative(),
  totalBatches: z.number().int().nonnegative(),
  floor: z.enum(["Critical", "High", "Medium", "Low", "Info"]),
  selectionHash: z.string().regex(/^[a-f0-9]{64}$/i),
  observations: z.array(
    z.object({
      summary: z.string(),
      whyItMatters: z.string(),
      eventIds: z.array(z.string()),
      hosts: z.array(z.string()).optional(),
      firstSeen: z.string().optional(),
      lastSeen: z.string().optional(),
    }),
  ),
  batchesFailed: z.number().int().nonnegative(),
});

function str(v: unknown, max: number): string {
  return String(v ?? "")
    .trim()
    .slice(0, max);
}

function strList(v: unknown, max: number): string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of v) {
    const s = String(item ?? "").trim();
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
    if (out.length >= max) break;
  }
  return out;
}

/**
 * Validate a batch's raw JSON into observations. Unknown fields (a smuggled `severity`, `title`, …)
 * are dropped by construction because only the known fields are read. An observation whose event ids
 * are all unknown to the case is discarded entirely — an observation with no real evidence behind it
 * is exactly the fabrication this design exists to prevent.
 */
export function sanitizeObservations(raw: unknown, validEventIds: ReadonlySet<string>): Observation[] {
  const list = (raw as { observations?: unknown })?.observations;
  if (!Array.isArray(list)) return [];
  const out: Observation[] = [];
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const o = item as Record<string, unknown>;
    const eventIds = strList(o.eventIds, EVENT_IDS_MAX).filter((id) => validEventIds.has(id));
    if (!eventIds.length) continue;
    const summary = str(o.summary, SUMMARY_MAX);
    if (!summary) continue;
    const hosts = strList(o.hosts, HOSTS_MAX);
    const firstSeen = str(o.firstSeen, 40);
    const lastSeen = str(o.lastSeen, 40);
    out.push({
      summary,
      whyItMatters: str(o.whyItMatters, WHY_MAX),
      eventIds,
      ...(hosts.length ? { hosts } : {}),
      ...(firstSeen ? { firstSeen } : {}),
      ...(lastSeen ? { lastSeen } : {}),
    });
    if (out.length >= OBSERVATION_CAP_PER_BATCH) break;
  }
  return out;
}

/**
 * The prompt block the FINAL synthesis receives. Labelled explicitly as evidence from parts of the
 * timeline the model is not being shown row-by-row, so it weighs them as reported evidence rather
 * than assuming it saw them itself. The `whyItMatters` field is a batch analyst's read of a narrow
 * slice with no cross-batch visibility (it cannot know a file/command it flagged also appears,
 * benignly, under unrelated accounts on other hosts elsewhere in the case) — treat it as a lead to
 * weigh against the rest of the case, not as a settled verdict to repeat.
 */
export function renderObservationDigest(observations: readonly Observation[]): string {
  if (!observations.length) return "";
  const lines = observations.map((o) => {
    const where = o.hosts?.length ? ` on ${o.hosts.join(", ")}` : "";
    const when = o.firstSeen
      ? ` (${o.firstSeen}${o.lastSeen && o.lastSeen !== o.firstSeen ? ` → ${o.lastSeen}` : ""})`
      : "";
    const why = o.whyItMatters ? ` — ${o.whyItMatters}` : "";
    return promptLine(`- ${o.summary}${where}${when}${why} [events: ${o.eventIds.join(", ")}]`);
  });
  return (
    "DEEP-PASS OBSERVATIONS (a batched read of the REST of the timeline — these events are NOT shown " +
    "to you row-by-row below). The `summary` on each line is factual. The clause after the dash is " +
    "one batch analyst's WHY-IT-MATTERS READ of that narrow slice, written with no visibility into the " +
    "rest of the case — including whether the same file/command/account recurs elsewhere, which would " +
    "change the read entirely (e.g. the same installer run by several unrelated employees is routine " +
    "software deployment, not attacker tooling, however it reads in isolation). Corroborate against the " +
    "timeline rows you ARE shown below before elevating an observation into a finding, and do not restate " +
    "a batch's why-it-matters clause as your own confirmed conclusion. These observations carry no " +
    "severity verdict of their own.\n" +
    "The ids in each [events: …] list are REAL case event ids: when a finding rests on an observation, " +
    "copy those ids into that finding's relatedEventIds exactly as written. A finding built on an " +
    "observation but left with no relatedEventIds cannot be verified by the analyst and will have its " +
    "confidence capped, so do not omit them.\n" +
    fenceEvidence("observations", lines.join("\n")) +
    "\n\n"
  );
}

// Condensing rounds before the run gives up and reports what would need to change. Three is plenty:
// each round divides the observation count by the per-batch cap, so even thousands collapse fast.
export const MAX_CONDENSE_ROUNDS = 3;

/** Whether the rendered digest fits the tokens left for it in the final synthesis prompt. */
export function digestFitsBudget(observations: readonly Observation[], budgetTokens: number): boolean {
  if (budgetTokens <= 0) return false;
  return estimateTokens(renderObservationDigest(observations)) <= budgetTokens;
}

/**
 * Group observations into condense batches when the digest is too large; empty when it already fits.
 * Each returned batch is condensed by one AI call under the SAME observations-only contract, so a
 * round can never introduce a verdict either.
 */
export function planCondenseRounds(
  observations: readonly Observation[],
  budgetTokens: number,
  perBatch: number,
): Observation[][] {
  if (digestFitsBudget(observations, budgetTokens)) return [];
  const size = Math.max(2, Math.floor(perBatch) || 2);
  const out: Observation[][] = [];
  for (let i = 0; i < observations.length; i += size) out.push(observations.slice(i, i + size));
  return out;
}

export { SEVERITY_RANK };
