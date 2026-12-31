// The case half of patternRowSupport.ts (#4048): after an import that carried sign-ins (or stated a
// named location) is committed, re-judge every derived sign-in row, note or un-note it, and restate
// its super-timeline copy (write only — nothing of the copy reaches the forensic timeline or a model).

import type { ImportContext } from "./importContext.js";
import {
  AUTH_OBSERVATION_QUERY_MAX,
  type AuthObservationCursor,
  type AuthObservationStore,
  type StoredAuthObservation,
} from "../authObservationStore.js";
import { rewriteRows } from "../forensicRowRewrite.js";
import { SCAN_PAGE_ROWS } from "../forensicRows.js";
import { patternRowSupport, withSupport, type PatternSupport } from "../patternRowSupport.js";
import { isPatternRowId, planPatternRestate } from "../patternRowRestate.js";
import { SIGNIN_LOOKBACK_HOURS } from "../signInAfterFailures.js";
import type { ForensicEvent } from "../stateTypes.js";
import { getServerLogger } from "../../logging/serverLogger.js";

const PAGE = 5_000;
const HOUR_MS = 3_600_000;

/** Every stored sign-in of one account, or null past the query cap. */
async function readAccount(
  store: AuthObservationStore,
  caseId: string,
  account: string,
): Promise<StoredAuthObservation[] | null> {
  const out: StoredAuthObservation[] = [];
  let after: AuthObservationCursor | undefined;
  for (;;) {
    const page = await store.queryPage(caseId, { account, after, limit: PAGE });
    out.push(...page.observations);
    if (!page.next) return out;
    if (out.length >= AUTH_OBSERVATION_QUERY_MAX) return null;
    after = page.next;
  }
}

// "Qualifies again" is only trusted while nothing in the success's look-back can have been pruned: a
// pruned disqualifying sign-in would otherwise take the note off.
async function windowHeld(store: AuthObservationStore, caseId: string, success?: StoredAuthObservation) {
  const t = Date.parse(success?.timestamp ?? "");
  if (!Number.isFinite(t)) return false;
  const newestAllowed = t - 2 * SIGNIN_LOOKBACK_HOURS * HOUR_MS + store.retentionHours() * HOUR_MS;
  const since = new Date(newestAllowed + 1).toISOString();
  // Undone uploads count too (#4063): their dates may have pruned the look-back before the Undo.
  const newer = await store.queryPage(caseId, { since, limit: 1, includeUndone: true });
  return newer.observations.length === 0;
}

async function derivedRowIds(ctx: ImportContext, caseId: string): Promise<string[]> {
  const ids: string[] = [];
  for await (const batch of ctx.opts.stateStore.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
    for (const e of batch) if (isPatternRowId(e.id)) ids.push(e.id);
  return ids;
}

async function judge(
  ctx: ImportContext,
  store: AuthObservationStore,
  caseId: string,
  rows: readonly ForensicEvent[],
): Promise<Map<string, PatternSupport>> {
  const ledger = (await ctx.opts.stateStore.loadOverviewWithoutIocs(caseId)).namedLocations ?? [];
  const accounts = new Map<string, StoredAuthObservation[] | null>();
  const verdicts = new Map<string, PatternSupport>();
  for (const row of rows) {
    const account = row.canonical?.account?.name?.trim().toLowerCase();
    if (!account) continue;
    if (!accounts.has(account)) accounts.set(account, await readAccount(store, caseId, account));
    const observations = accounts.get(account);
    if (!observations) continue;
    const verdict = patternRowSupport(row, observations, ledger);
    if (verdict.state === "supported" && !(await windowHeld(store, caseId, verdict.success))) continue;
    verdicts.set(row.id, verdict);
  }
  return verdicts;
}

export async function restateCopies(
  ctx: ImportContext,
  caseId: string,
  ids: readonly string[],
): Promise<void> {
  const superStore = ctx.opts.superTimelineStore;
  if (!superStore) return;
  const rows = (await ctx.opts.stateStore.forensicRowsById(caseId, ids)).map((r) => r.event);
  const { after } = await planPatternRestate(superStore, caseId, rows);
  if (after.length) await superStore.rehome(caseId, after);
}

/**
 * Call after the import's merge is committed, outside the state lock, with what the import read: one
 * that carried no sign-in and stated no named location cannot change a verdict. Non-fatal: the import
 * is already saved, and the next import that carries sign-ins judges every row again.
 */
export async function reviewPatternRows(
  ctx: ImportContext,
  caseId: string,
  read: { signInObservations: number | readonly unknown[]; namedLocations?: readonly unknown[] },
): Promise<void> {
  const store = ctx.opts.authObservationStore;
  const signIns =
    typeof read.signInObservations === "number" ? read.signInObservations : read.signInObservations.length;
  if (!store || !(signIns || read.namedLocations?.length)) return;
  try {
    const written = await ctx.withStateLock(caseId, async () => {
      const ids = await derivedRowIds(ctx, caseId);
      if (!ids.length) return 0;
      const rows = await ctx.opts.stateStore.forensicRowsById(caseId, ids);
      const events = rows.map((r) => r.event);
      const verdicts = await judge(ctx, store, caseId, events);
      const changed = await rewriteRows(ctx.opts.stateStore, caseId, rows, (e) => {
        const verdict = verdicts.get(e.id);
        return verdict ? withSupport(e, verdict) : e;
      });
      await restateCopies(ctx, caseId, ids);
      return changed.length;
    });
    if (written) ctx.opts.onState?.(await ctx.opts.stateStore.load(caseId));
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: derived sign-in rows not re-checked — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
  }
}
