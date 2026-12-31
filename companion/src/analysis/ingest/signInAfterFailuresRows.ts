// Sign-in-after-failures rows of one import (#4010), shared by the whole-file paths (cloudImports.ts)
// and the streamed path (cloudStreamImport.ts). Run AFTER the import's sign-in observations were
// appended to the store, so failures and the success may come from different uploads, in either
// order — the same shape as mfaFatigueRows.ts, over the store only (never the super-timeline).

import type { ImportContext } from "./importContext.js";
import { aggregateEvents } from "../eventAggregate.js";
import {
  AUTH_OBSERVATION_QUERY_MAX,
  type AuthObservationCursor,
  type StoredAuthObservation,
} from "../authObservationStore.js";
import { fatigueEventId } from "../mfaFatigue.js";
import {
  signInAfterFailuresEpisodes,
  signInAfterFailuresPatternRows,
  isSignInAfterFailuresInput,
  SIGNIN_AFTER_FAILURES_AGG_PREFIX,
  SIGNIN_AFTER_FAILURES_MAX,
  SIGNIN_LOOKBACK_HOURS,
} from "../signInAfterFailures.js";
import { fatigueSpan, type FatigueResult } from "./mfaFatigueRows.js";
import { dormantMfaEventId } from "../dormantMfa.js";
import { mfaSkipEventId } from "../namedLocationMfaSkip.js";
import type { FatigueSpan } from "../mfaFatigue.js";

const PAGE = 5_000;
const LOOKBACK_MS = SIGNIN_LOOKBACK_HOURS * 3_600_000;

/** The stable timeline id of a stored-sign-in pattern row (fatigue, MFA skip or this one), else undefined. */
export function signInEpisodeId(e: { aggKey?: string }): string | undefined {
  const k = e.aggKey;
  if (!k?.startsWith(SIGNIN_AFTER_FAILURES_AGG_PREFIX))
    return fatigueEventId(e) ?? mfaSkipEventId(e) ?? dormantMfaEventId(e);
  const identity = k.slice(SIGNIN_AFTER_FAILURES_AGG_PREFIX.length);
  return /^[0-9a-f]{16}$/.test(identity) ? `signin-after-failures-${identity}` : undefined;
}

// Twice the look-back before the span: the failures, and the earlier successes that show an address
// was already the account's own. Once after it: a success stored earlier, whose failures arrive now.
async function readSpan(
  ctx: ImportContext,
  caseId: string,
  lo: number,
  hi: number,
): Promise<{ observations: StoredAuthObservation[]; truncated: boolean } | null> {
  const store = ctx.opts.authObservationStore;
  if (!store) return null;
  const since = new Date(lo - 2 * LOOKBACK_MS).toISOString();
  const until = new Date(hi + LOOKBACK_MS).toISOString();
  const observations: StoredAuthObservation[] = [];
  let after: AuthObservationCursor | undefined;
  for (;;) {
    const page = await store.queryPage(caseId, { since, until, after, limit: PAGE });
    // Only what the detector reads counts against the cap.
    observations.push(...page.observations.filter(isSignInAfterFailuresInput));
    if (!page.next) return { observations, truncated: false };
    if (observations.length >= AUTH_OBSERVATION_QUERY_MAX) return { observations, truncated: true };
    after = page.next;
  }
}

/**
 * The rows for every episode whose success this import's evidence can complete (re-emitted rows
 * upsert by signInEpisodeId). Without a store the pass runs over this import's observations only.
 */
export async function signInAfterFailuresRows(
  ctx: ImportContext,
  caseId: string,
  idPrefix: string,
  own: ReadonlyArray<Omit<StoredAuthObservation, "importBatch">>,
  // Every observation, UAL logons included: this pass reads them.
  span: FatigueSpan | null = fatigueSpan(own.map(({ timestamp }) => ({ timestamp }))),
): Promise<FatigueResult> {
  const lo = Date.parse(span?.earliest ?? "");
  const hi = Date.parse(span?.latest ?? "");
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) return { events: [], truncated: false };
  const stored = await readSpan(ctx, caseId, lo, hi);
  const observations = stored?.observations ?? own.map((o) => ({ ...o, importBatch: idPrefix }));
  const truncated = stored?.truncated ?? false;
  const episodes = signInAfterFailuresEpisodes(observations).filter((e) => {
    const t = Date.parse(e.success.timestamp);
    return t >= lo && t <= hi + LOOKBACK_MS;
  });
  if (!episodes.length) return { events: [], truncated };
  const rows = signInAfterFailuresPatternRows(episodes, { truncatedHistory: truncated });
  return { events: aggregateEvents(rows, { maxEvents: SIGNIN_AFTER_FAILURES_MAX + 1 }).events, truncated };
}
