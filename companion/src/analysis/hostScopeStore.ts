import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { atomicWrite } from "../storage/atomicWrite.js";
import type { CaseStore } from "../storage/caseStore.js";

// Analyst decisions for the host scope ledger, in state/host-scope.json. DECISIONS ONLY — every
// derived field is recomputed on read, so an import can never desynchronise this file.
//
// Deliberate divergence from the zod `.catch()` side-file stores (assetOverrides, playbook…): a
// corrupt file here FAILS the read instead of degrading to empty. Those stores hold derived or
// cosmetic state that can be rebuilt; this one holds signed assertions about whether a machine is
// clean, and silently returning "no decisions" would erase them. SourceTrustStore already rethrows
// anything that is not ENOENT — this is the same posture, made explicit.

export type HostScopeStatus = "unknown" | "suspected" | "confirmed" | "cleared" | "out-of-scope";

const statusSchema = z.enum(["unknown", "suspected", "confirmed", "cleared", "out-of-scope"]);

const basisSchema = z.object({
  sources: z.array(z.string()),
  windowCovered: z.boolean(),
  tacticsCovered: z.array(z.string()),
  evidenceFingerprint: z.string(),
  // #3419: what the decision was judged against, kept apart so staleness can tell which input moved.
  // One optional object: a decision has all of it or none (recorded before #3419, or rewritten by an
  // older build, which drops unknown fields) and then falls back to `evidenceFingerprint`.
  scope: z
    .object({
      hostFingerprint: z.string(),
      caseTactics: z.array(z.string()),
      window: z.object({ start: z.string().nullable(), end: z.string().nullable() }),
    })
    .optional(),
});

const decisionSchema = z.object({
  host: z.string().min(1),
  from: statusSchema,
  to: statusSchema,
  reason: z.string(),
  analyst: z.string(),
  at: z.string(),
  basis: basisSchema,
  // #3449: the panel's per-submission id, so a decision retried after a lost answer is recorded
  // once. Optional: decisions recorded before it (or rewritten by an older build) have none.
  submissionId: z.string().optional(),
});

const fileSchema = z.object({
  version: z.literal(1),
  decisions: z.array(decisionSchema),
});

export type ClearanceBasis = z.infer<typeof basisSchema>;
export type HostScopeDecision = z.infer<typeof decisionSchema>;

/** The same submission id was already recorded for a different host or status (#3449). */
export class HostScopeSubmissionConflict extends Error {}

export class HostScopeStore {
  constructor(private readonly cases: Pick<CaseStore, "stateDir">) {}

  // Per-case append queue. Two analysts deciding on the same case concurrently would otherwise both
  // read the same array and both write it back, and the second write would silently drop the first
  // analyst's SIGNED decision — the one thing an append-only audit trail may never do. Each case
  // gets a promise chain so its read-modify-write runs to completion before the next one starts.
  private readonly appendQueue = new Map<string, Promise<unknown>>();

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "host-scope.json");
  }

  // Run `job` after every append already queued for this case. The chain itself never rejects — a
  // failed append must not poison the queue for the next writer — while the caller still sees its
  // own error.
  private enqueue<T>(caseId: string, job: () => Promise<T>): Promise<T> {
    const prior = this.appendQueue.get(caseId) ?? Promise.resolve();
    const run = prior.then(job, job);
    this.appendQueue.set(
      caseId,
      run.catch(() => undefined),
    );
    return run;
  }

  async load(caseId: string): Promise<HostScopeDecision[]> {
    let raw: string;
    try {
      raw = await readFile(this.path(caseId), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }

    let json: unknown;
    try {
      json = JSON.parse(raw);
    } catch {
      throw new Error(
        `host-scope.json for case ${caseId} is not valid JSON; it was left untouched so no analyst decision is lost`,
      );
    }

    const parsed = fileSchema.safeParse(json);
    if (!parsed.success) {
      throw new Error(
        `host-scope.json for case ${caseId} does not match the decision schema and was left untouched: ${parsed.error.message}`,
      );
    }
    return parsed.data.decisions;
  }

  // Append-only: the decision log is the audit trail the report cites, so nothing is ever rewritten.
  // Validation happens before the queue so a malformed decision fails fast without taking a turn.
  // A repeat of a recorded `submissionId` (#3449, a retry after a lost answer) is checked INSIDE the
  // queue, so two in-flight copies cannot both pass — see isRecordedRetry. Existing entries are
  // never rewritten.
  async append(caseId: string, decision: HostScopeDecision): Promise<HostScopeDecision[]> {
    const validated = decisionSchema.parse(decision);
    return this.enqueue(caseId, async () => {
      const existing = await this.load(caseId);
      if (isRecordedRetry(existing, validated)) return existing;
      const decisions = [...existing, validated];
      await atomicWrite(this.path(caseId), JSON.stringify({ version: 1, decisions }, null, 2));
      return decisions;
    });
  }
}

function lastIndexWhere(decisions: HostScopeDecision[], match: (d: HostScopeDecision) => boolean): number {
  for (let i = decisions.length - 1; i >= 0; i--) if (match(decisions[i])) return i;
  return -1;
}

// True when `incoming` repeats a submission already recorded as the host's CURRENT decision, so it
// must not be appended again. A submission id is bound to one host and status: reusing it for any
// other is a client bug and throws HostScopeSubmissionConflict.
//
// The repeat only counts as a duplicate while the entry carrying the id is still the latest decision
// for that host. If someone decided on the host after it (analyst B reopened it before analyst A's
// lost-answer recovery reload), A's next press under the old id is a NEW intent and is appended.
// The new entry keeps the id on purpose: it is matched against the LAST entry carrying the id, so a
// lost answer on this second press is still recorded once, and the conflict check below keeps every
// entry sharing an id on the same host and status, so a shared id can never point dedupe at a
// different decision.
function isRecordedRetry(existing: HostScopeDecision[], incoming: HostScopeDecision): boolean {
  const id = incoming.submissionId;
  if (!id) return false;
  const priorAt = lastIndexWhere(existing, (d) => d.submissionId === id);
  if (priorAt < 0) return false;
  const prior = existing[priorAt];
  if (prior.host !== incoming.host || prior.to !== incoming.to) {
    throw new HostScopeSubmissionConflict(
      `submission ${id} was already recorded for another host or status; nothing was recorded`,
    );
  }
  return lastIndexWhere(existing, (d) => d.host === incoming.host) === priorAt;
}
