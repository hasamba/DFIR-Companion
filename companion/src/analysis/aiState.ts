import type { CustomEntity } from "./anonymize.js";
import type { NearDuplicate } from "./hostAlias.js";
import { isTerminal, SERVER_RESTART, type Job } from "./jobRegistry.js";

/**
 * What a case's AI is ACTUALLY doing, derived from state the server already holds.
 *
 * WHY THIS EXISTS. `ai_status` is pushed from 155 call sites over a websocket and the dashboard's
 * header pill is its only consumer, so the pill's state lived exclusively in that event stream.
 * Nothing ever reconciled it with the case. Every other surface — the Now cockpit, the gate chips —
 * derives from the server and self-corrects on load; the pill could not, and three separate bugs
 * came out of that one gap:
 *
 *   1. it announced "synthesizing" for a run the merge gate would refuse   (#577, wrong event)
 *   2. it stayed "on hold" after the last Presidio approval cleared        (#579, absent event)
 *   3. it said "ready (waiting for activity)" after a reload on a held case
 *
 * The third is the plainest statement of the problem: the pill's initial state came from `/health`,
 * which is server-wide and cannot know anything about a case. Pressing F5 on a held case produced a
 * pill reading "ready" beside a cockpit reading "on hold".
 *
 * So this is the correction, not a replacement. Pushed events remain the fast path for live progress
 * (they carry per-file import counts this derivation cannot know); the derived read is what the
 * client falls back to whenever it needs the truth rather than the latest rumour.
 *
 * PURE, like deriveCockpit: the caller supplies the facts. The route composes the stores.
 */

export type AiStateKind = "off" | "idle" | "analyzing" | "blocked" | "error";

/** A gate holding synthesis. `count` is how many decisions are outstanding. */
export interface AiHold {
  kind: "host-duplicates" | "presidio";
  count: number;
  detail: string;
}

export interface AiState {
  state: AiStateKind;
  detail: string;
  /**
   * Gates holding synthesis — reported ALONGSIDE `state`, not instead of it.
   *
   * A job can be genuinely running while a gate is pending: an import proceeds even though
   * synthesis is held. Collapsing that to "blocked" would hide real work, which is bug #1 in
   * reverse. So `state` says what is happening and `holds` says what cannot happen, and the pill
   * can render "importing… (analysis on hold)" from the two together.
   */
  holds: AiHold[];
  /** Work in flight right now, so the pill can name it rather than guess. */
  running: { kind: string; label: string }[];
  /**
   * Is the per-case live-analysis toggle off?
   *
   * A REPORTED FACT, NOT A STATE, and the distinction is load-bearing. `AiControl.enabled` gates the
   * LIVE screenshot loop only — manual re-synthesis, second opinion, deep pass and imports all run
   * with it off (see analysis/aiControl.ts, and the note in composition/captureAnalysis.ts about
   * routes that must set their own phase because of exactly this). It also defaults to false, so
   * folding it into "off" would report every fresh case as switched off, and would report a case
   * genuinely held at a gate as merely paused — hiding the decision the analyst has to make.
   */
  livePaused: boolean;
  /**
   * #1599: the stored conclusions no longer match the case. Only four actions start a synthesis;
   * every other change marks this instead, and the pill says so rather than "up to date".
   */
  outOfDate: boolean;
}

/** The synth-meta out-of-date marker, structurally — see analysis/synthMeta.ts. */
export interface AiStateOutOfDate {
  reason: string;
}

/** The reason the Presidio route marks with when its last approval clears the gate. */
export const PRESIDIO_CLEARED_REASON = "presidio-cleared";

/**
 * #3818: an automatic synthesis is scheduled or queued but has not run yet. Persisted so a restart
 * that loses the in-memory run still reads "out of date"; the run that follows clears it.
 */
export const SYNTHESIS_OWED_REASON = "new evidence waiting for synthesis";

/**
 * AI-call labels whose hold means the case's conclusions never got their run: a synthesis, the deep
 * pass (which ends in one), the per-finding task pass inside a synthesis, and the evidence-arrival
 * extraction (screenshot windows, CSV/log imports and their up-front pre-scan) that leads into one.
 * Every other label is an on-demand feature the analyst re-runs from its own button — clearing its
 * hold leaves the conclusions as they were.
 */
export const SYNTHESIS_HOLD_FEATURES: ReadonlySet<string> = new Set([
  "synthesis",
  "deep-pass-observe",
  "finding-tasks",
  "extract",
  "csv",
  "log",
  "import-prescan",
  "ai", // analyzeRestored's default label: unknown, so take the safe side
]);

/**
 * Did the gate that just cleared hold a synthesis? `null` (a pending file written before features
 * were recorded) and an empty record both answer yes — the old behaviour, so an unknown hold never
 * leaves the pill reading "up to date" over a run that never happened.
 */
export function presidioHeldSynthesis(features: readonly string[] | null): boolean {
  if (!features || features.length === 0) return true;
  return features.some((f) => SYNTHESIS_HOLD_FEATURES.has(f));
}

/**
 * The marker as the analyst should see it. A case that has never finished a synthesis has no
 * conclusions, so no change can make them out of date — the marker is dropped until the first run
 * (which clears it anyway). The Presidio-cleared marker is the exception: it says the held run is
 * now ready, which is true before the first run too.
 */
export function effectiveOutOfDate<T extends AiStateOutOfDate>(
  marker: T | null | undefined,
  lastSynthesizedAt: string | null | undefined,
): T | null {
  if (!marker) return null;
  if (marker.reason === PRESIDIO_CLEARED_REASON) return marker;
  return lastSynthesizedAt?.trim() ? marker : null;
}

export interface AiStateInput {
  /** Is any model configured at all (server-wide). */
  aiConfigured: boolean;
  /** The per-case LIVE-analysis toggle. See `AiState.livePaused` — this is not "AI is off". */
  enabled: boolean;
  hostDuplicates?: readonly NearDuplicate[];
  presidioPending?: readonly CustomEntity[];
  jobs?: readonly Job[];
  /** #1599: the synth-meta out-of-date marker, or null/absent when the conclusions are current. */
  outOfDate?: AiStateOutOfDate | null;
  /**
   * #2265: screenshots a failed window still owes — the caller words it (describeAnalysisHold in
   * analysis/aiControl.ts, a layer this module may not import), absent when nothing is held.
   */
  screenshotHold?: { detail: string; gaveUp: boolean } | null;
  /**
   * #3785: the forensic timeline holds evidence and no synthesis has ever finished. Derived by the
   * caller, not a marker: a restart inside the auto-synthesis debounce leaves no marker at all, and
   * the #1674 rule (effectiveOutOfDate) hides the "AI was off" one on a never-synthesized case.
   */
  unsynthesizedEvidence?: boolean;
  /** #3785: an automatic synthesis is debounced, queued or waiting — the run is coming. */
  synthesisScheduled?: boolean;
}

const BROKEN: readonly Job["status"][] = ["failed", "interrupted"];

function holdsOf(input: AiStateInput): AiHold[] {
  const holds: AiHold[] = [];
  const dupes = input.hostDuplicates ?? [];
  if (dupes.length > 0) {
    holds.push({
      kind: "host-duplicates",
      count: dupes.length,
      // Same wording as HostMergeDecisionRequired's message, so the pill, the cockpit card and the
      // route's 409 all say the same thing about the same hold.
      detail: `${dupes.length} possible duplicate host${dupes.length === 1 ? "" : "s"} awaiting a merge decision`,
    });
  }
  const presidio = input.presidioPending ?? [];
  if (presidio.length > 0) {
    holds.push({
      kind: "presidio",
      count: presidio.length,
      detail: `${presidio.length} Presidio finding${presidio.length === 1 ? "" : "s"} awaiting approval`,
    });
  }
  return holds;
}

/**
 * The most recently ENDED job, or undefined when none has ended.
 *
 * Used to decide whether the resting state is an error. Deliberately the latest one rather than
 * "any failure present": a synthesis that failed an hour ago, followed by a successful import,
 * must not leave the pill red forever — the cockpit's activity cards are where run history belongs.
 */
function lastEnded(jobs: readonly Job[]): Job | undefined {
  return jobs
    .filter((job) => job.endedAt)
    .sort((a, b) => String(a.endedAt).localeCompare(String(b.endedAt)))
    .pop();
}

export function deriveAiState(input: AiStateInput): AiState {
  const holds = holdsOf(input);
  const jobs = input.jobs ?? [];
  // Active = not terminal, from the job registry itself (#2425): no second copy of the status list.
  const active = jobs.filter((job) => !isTerminal(job.status));
  const running = active.map((job) => ({ kind: job.kind, label: job.label ?? job.kind }));

  const livePaused = !input.enabled;
  const outOfDate = Boolean(input.outOfDate);
  const common = { holds, running, livePaused, outOfDate };

  // "Off" means nothing can run AT ALL, which is only true with no model configured. The per-case
  // toggle is deliberately NOT here — see AiState.livePaused.
  if (!input.aiConfigured) {
    return { state: "off", detail: "no AI model configured", ...common };
  }

  // Real work in flight beats a hold: see the note on `holds`. The hold still rides along.
  if (active.length > 0) {
    const first = active[0];
    return { state: "analyzing", detail: first.label ?? `${first.kind} ${first.status}`, ...common };
  }

  // Above the failure check on purpose: a gate is a live obligation on the analyst, while the last
  // job's error is history. A case that is both held and carrying an old failure needs the decision
  // surfaced, not the post-mortem.
  if (holds.length > 0) {
    return { state: "blocked", detail: holds.map((hold) => hold.detail).join("; "), ...common };
  }

  // #2265: screenshots a failed window still owes. Without this the pill read "up to date" while
  // they waited for a retry. A hold that used up its retries needs the analyst, so it is an error.
  const held = input.screenshotHold;
  if (held) return { state: held.gaveUp ? "error" : "idle", detail: held.detail, ...common };

  const last = lastEnded(jobs);
  // A server restart is the analyst's own action, not a failure — and the job it stopped need not
  // be AI work at all (an import never calls a model). Painting it red as "AI: error" sent analysts
  // hunting for a broken provider on a case whose AI never ran. Say what happened, without the red;
  // the jobs list keeps the interrupted row, with a Resume button only for a resumable job.
  if (last && last.status === "interrupted" && last.failure?.code === SERVER_RESTART) {
    const next = last.resumable ? "resume it from the jobs list" : "run it again";
    return {
      state: "idle",
      detail: `${last.label ?? last.kind} was stopped by a server restart — ${next}`,
      ...common,
    };
  }
  if (last && BROKEN.includes(last.status)) {
    return {
      state: "error",
      detail: last.error || last.detail || `${last.kind} ${last.status}`,
      ...common,
    };
  }

  // #3785: a pending automatic run says so instead of "press Re-synthesize", or every capture window
  // would flash stale through the debounce. #3818: above the marker, because that run now leaves an
  // owed marker while it waits, and the run either clears or re-marks any older one.
  if (input.synthesisScheduled) {
    return { state: "idle", detail: "synthesis scheduled", ...common, outOfDate: false };
  }
  if (input.outOfDate) {
    // A cleared gate is not a change to the evidence: the run it held simply never happened, so the
    // case is ready rather than stale. Both leave the run to the analyst.
    const detail =
      input.outOfDate.reason === PRESIDIO_CLEARED_REASON
        ? "ready — press Re-synthesize"
        : "conclusions out of date — press Re-synthesize";
    return { state: "idle", detail, ...common };
  }

  // #3785: evidence with no conclusions behind it is not "up to date".
  if (input.unsynthesizedEvidence) {
    const detail = "evidence not yet synthesized — press Re-synthesize";
    return { state: "idle", detail, ...common, outOfDate: true };
  }

  return {
    state: "idle",
    detail: livePaused ? "up to date — live analysis paused" : "up to date",
    ...common,
  };
}
