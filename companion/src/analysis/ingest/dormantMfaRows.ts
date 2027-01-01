// The case half of dormantMfa.ts. The rows are built after an import stored its sign-ins and
// registrations, from every upload of the case. After the import landed, each such row is judged
// again: sign-ins that arrive later can show the account was in use. Such a row is kept and says so,
// as the other sign-in rows do (patternRowSupport.ts).

import type { AuthObservationCursor, AuthObservationStore } from "../authObservationStore.js";
import {
  DORMANT_DAYS,
  DORMANT_MFA_ROWS_MAX,
  RETURN_DAYS,
  DormantMfaBuilder,
  dormantAccountKey,
  dormantMfaRows,
  identityOf,
  type DormantEpisode,
  type DormantReport,
} from "../dormantMfa.js";
import { rewriteRows } from "../forensicRowRewrite.js";
import { SCAN_PAGE_ROWS } from "../forensicRows.js";
import { withSupport } from "../patternRowSupport.js";
import type { SiemEvent } from "../siemImport.js";
import { aggregateEvents } from "../eventAggregate.js";
import { getServerLogger } from "../../logging/serverLogger.js";
import type { PersonSignIn } from "../personSignInRow.js";
import type { ImportContext } from "./importContext.js";
import type { EvidenceSpan, PersonEvidence } from "./personSignInRows.js";
import { restateCopies } from "./patternRowSupportPass.js";

/** Rows read at most, as for the Unusual Sign-ins panel. Past it nothing is claimed. */
const READ_MAX = 2_000_000;
const DAY_MS = 86_400_000;
const DORMANT_ROW_ID = /^dormant-mfa-([0-9a-f]{16})$/;

type Reading = { report: DormantReport } | { tooLarge: number } | null;

/** One action is often several records: a note counts each account and day once, as the rows do. */
const accountDays = (registrations: readonly PersonSignIn[]): number =>
  new Set(registrations.map(identityOf)).size;

/** `from`: the import's earliest evidence. A registration before it cannot be affected by the import. */
async function readReport(store: AuthObservationStore, caseId: string, from = -Infinity): Promise<Reading> {
  const marks = await store.personSignInMarks(caseId);
  const registrations = marks.filter((m) => m.mark === "mfa-registered");
  const newest = marks.reduce(
    (max, m) => (m.mark === "mfa-registered" ? Math.max(max, Date.parse(m.timestamp)) : max),
    -Infinity,
  );
  if (!registrations.length || newest < from) return null;
  if ((await store.personSignInCount(caseId)) > READ_MAX) return { tooLarge: accountDays(registrations) };
  const builder = new DormantMfaBuilder(marks);
  let after: AuthObservationCursor | undefined;
  for (;;) {
    const page = await store.personSignInPage(caseId, after);
    builder.add(page.signIns);
    // Nothing after the newest registration can change a verdict.
    if (!page.next || page.next.ms > newest) return { report: builder.finish() };
    after = page.next;
  }
}

const uncheckedNote = (n: number, why: string): string =>
  `${n} MFA registration(s) in this case not checked for a long-unused account: ${why}`;

// The time that decides one registration: from the last sign-in before the silence, or from the start
// of the days the logs must cover.
const windowOf = (r: PersonSignIn, last?: number): EvidenceSpan => {
  const hi = Date.parse(r.timestamp);
  const lo = hi - (DORMANT_DAYS + RETURN_DAYS) * DAY_MS;
  return { lo: Math.min(lo, last ?? lo), hi };
};

const meets = (a: EvidenceSpan | undefined, b: EvidenceSpan): boolean => !!a && a.lo <= b.hi && a.hi >= b.lo;

// An import adds a row when it brought evidence on that account, or brought sign-ins that complete the
// coverage of a row the case does not hold. Any other import must not claim the row as its own.
async function broughtBy(
  ctx: ImportContext,
  caseId: string,
  evidence: PersonEvidence,
  episodes: readonly DormantEpisode[],
): Promise<DormantEpisode[]> {
  const near = episodes.filter((e) => meets(evidence.span, windowOf(e.registration, e.last?.ms)));
  if (!near.length) return [];
  const ids = near.map((e) => `dormant-mfa-${e.identity}`);
  const held = new Set((await ctx.opts.stateStore.forensicRowsById(caseId, ids)).map((r) => r.event.id));
  return near.filter(
    (e, i) =>
      !held.has(ids[i]) ||
      meets(
        evidence.accounts.get(dormantAccountKey(e.registration.account)),
        windowOf(e.registration, e.last?.ms),
      ),
  );
}

/** The rows this import's evidence supports, and what its import note must say. */
export async function dormantMfaPass(
  ctx: ImportContext,
  caseId: string,
  evidence: PersonEvidence,
): Promise<{ events: SiemEvent[]; note: string }> {
  const store = ctx.opts.authObservationStore;
  const reading = store && evidence.span ? await readReport(store, caseId, evidence.span.lo) : null;
  if (!reading) return { events: [], note: "" };
  if ("tooLarge" in reading)
    return { events: [], note: uncheckedNote(reading.tooLarge, "the case holds too many sign-ins") };
  const episodes = await broughtBy(ctx, caseId, evidence, reading.report.episodes);
  const unchecked = accountDays(reading.report.unchecked.filter((r) => meets(evidence.span, windowOf(r))));
  const omitted = episodes.length - DORMANT_MFA_ROWS_MAX;
  const note = [
    unchecked
      ? uncheckedNote(unchecked, `the imported sign-in logs do not cover the ${DORMANT_DAYS} days before`)
      : "",
    omitted > 0 ? `${omitted} more long-unused account(s) that registered MFA not shown` : "",
  ];
  return {
    events: aggregateEvents(dormantMfaRows(episodes), { maxEvents: DORMANT_MFA_ROWS_MAX }).events,
    note: note.filter(Boolean).join("; "),
  };
}

async function dormantRowIds(ctx: ImportContext, caseId: string): Promise<string[]> {
  const ids: string[] = [];
  for await (const batch of ctx.opts.stateStore.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
    for (const e of batch) if (DORMANT_ROW_ID.test(e.id)) ids.push(e.id);
  return ids;
}

/** Call after an import that stored sign-ins landed. Non-fatal: the next such import judges again. */
export async function reviewDormantMfa(ctx: ImportContext, caseId: string): Promise<void> {
  const store = ctx.opts.authObservationStore;
  if (!store) return;
  try {
    if (!(await store.personSignInMarks(caseId)).length) return;
    const written = await ctx.withStateLock(caseId, async () => {
      const ids = await dormantRowIds(ctx, caseId);
      if (!ids.length) return 0;
      const reading = await readReport(store, caseId);
      if (!reading || "tooLarge" in reading) return 0;
      const { verdicts } = reading.report;
      const rows = await ctx.opts.stateStore.forensicRowsById(caseId, ids);
      const changed = await rewriteRows(ctx.opts.stateStore, caseId, rows, (e) => {
        const verdict = verdicts.get(DORMANT_ROW_ID.exec(e.id)?.[1] ?? "");
        return verdict ? withSupport(e, verdict) : e;
      });
      await restateCopies(ctx, caseId, ids);
      return changed.length;
    });
    if (written) ctx.opts.onState?.(await ctx.opts.stateStore.load(caseId));
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: long-unused account rows not re-checked — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
  }
}
