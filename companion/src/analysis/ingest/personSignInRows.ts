// Feeds the person sign-in record (#4386) from the raw records of an import, whole-file or streamed.
// Each attempt has its own ownership batch, apart from the sign-in store's: a re-import of a log the
// case already holds releases that one, and must still fill this record on an older case.

import { randomUUID } from "node:crypto";
import { SIGN_IN_BATCH_PREFIX } from "../caseSqliteWorkerSignIns.js";
import { currentMergeSession } from "../mergeSession.js";
import { dormantAccountKey } from "../dormantMfa.js";
import type { PersonSignIn } from "../personSignInRow.js";
import type { ImportContext } from "./importContext.js";
import { reviewDormantMfa, type DormantRead } from "./dormantMfaRows.js";
import { releaseIfNotLanded } from "./signInAttempt.js";

type Row = Record<string, unknown>;
export type PersonSignInReader = (rec: Row) => PersonSignIn[];

const CHUNK = 5_000;

/** The evidence times one import brought: over everyone, and per account. */
export interface PersonEvidence {
  span?: EvidenceSpan;
  accounts: ReadonlyMap<string, EvidenceSpan>;
  /** Gives the attempt the pass's read of the store, for its own review of the held rows (#4427). */
  keep?(read: DormantRead): void;
}

export interface EvidenceSpan {
  lo: number;
  hi: number;
}

const widened = (s: EvidenceSpan | undefined, ms: number): EvidenceSpan =>
  s ? { lo: Math.min(s.lo, ms), hi: Math.max(s.hi, ms) } : { lo: ms, hi: ms };

export interface PersonSignInAttempt {
  /** What `add` stored so far. */
  evidence(): PersonEvidence;
  /** Stores what `read` finds in `records`, a bounded chunk at a time. */
  add(records: readonly unknown[], read: PersonSignInReader): Promise<void>;
  /** After a successful import: confirms the hold, unless a drop batch still holds its merge. */
  landed(): Promise<void>;
  /** After a failed one: releases the hold unless the import's rows reached the case. */
  failed(): Promise<void>;
}

export function personSignInAttempt(
  ctx: ImportContext,
  caseId: string,
  opts: { label: string; idPrefix: string },
): PersonSignInAttempt {
  const batch = `${SIGN_IN_BATCH_PREFIX}person:${opts.idPrefix}:${randomUUID().slice(0, 8)}`;
  const store = ctx.opts.authObservationStore;
  let stored = false;
  let brought = 0;
  let kept: DormantRead | undefined;
  let span: EvidenceSpan | undefined;
  const accounts = new Map<string, EvidenceSpan>();
  const append = async (rows: PersonSignIn[]) => {
    if (!store || !rows.length) return;
    stored = true;
    for (const row of rows) {
      const ms = Date.parse(row.timestamp);
      const key = dormantAccountKey(row.account);
      span = widened(span, ms);
      accounts.set(key, widened(accounts.get(key), ms));
    }
    brought += await store.appendPersonSignIns(caseId, rows, { batch, label: opts.label });
  };
  return {
    evidence: () => ({ span, accounts, keep: (read) => void (kept = read) }),
    async add(records, read) {
      let rows: PersonSignIn[] = [];
      for (const rec of records) {
        if (typeof rec !== "object" || rec === null || Array.isArray(rec)) continue;
        rows.push(...read(rec as Row));
        if (rows.length < CHUNK) continue;
        await append(rows);
        rows = [];
      }
      await append(rows);
    },
    async landed() {
      const prior = kept;
      kept = undefined;
      if (!stored) return;
      if (!brought) return void (await store?.forgetPersonSignIns(caseId, batch));
      if (!currentMergeSession(caseId)?.heldLabels.includes(opts.label)) await store?.settle(caseId, batch);
      await reviewDormantMfa(ctx, caseId, prior); // new sign-ins can show an account was in use
    },
    async failed() {
      kept = undefined;
      if (stored) await releaseIfNotLanded(ctx, caseId, opts.label, batch);
    },
  };
}

/** Wraps a whole-file importer: it gets this attempt's person sign-in record to fill. */
export function withPersonSignIns<O extends { idPrefix: string; label: string }, R>(
  run: (ctx: ImportContext, caseId: string, text: string, opts: O, people: PersonSignInAttempt) => Promise<R>,
): (ctx: ImportContext, caseId: string, text: string, opts: O) => Promise<R> {
  return async (ctx, caseId, text, opts) => {
    const people = personSignInAttempt(ctx, caseId, opts);
    try {
      const result = await run(ctx, caseId, text, opts, people);
      await people.landed();
      return result;
    } catch (error) {
      await people.failed();
      throw error;
    }
  };
}
