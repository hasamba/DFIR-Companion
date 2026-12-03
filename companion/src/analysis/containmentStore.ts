import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { atomicWrite } from "../storage/atomicWrite.js";
import type { CaseStore } from "../storage/caseStore.js";

// Containment state per host and per account (#3230), in state/containment.json. Every change is an
// analyst's statement about a real-world action — "WS-042 was network isolated at T, proof: flow X".
// The Companion never isolates a host or resets an account itself, and nothing derived writes here:
// re-synthesis and imports never touch this file. Recurrence (containment.ts) is derived on read.
//
// Same posture as HostScopeStore: append-only, a per-case write queue, and a corrupt file FAILS the
// read instead of degrading to empty — silently returning "no changes" would erase signed records.

export const HOST_STATES = [
  "not-contained",
  "network-isolated",
  "persistence-removed",
  "reimaged",
  "verified-clean",
] as const;
export const ACCOUNT_STATES = [
  "at-risk",
  "disabled",
  "password-reset",
  "sessions-revoked",
  "mfa-reset",
  "verified-clean",
] as const;
export const PROOF_KINDS = ["event", "velociraptor-flow", "audit-log", "note"] as const;
export const SUBJECT_KINDS = ["host", "account"] as const;

export type HostState = (typeof HOST_STATES)[number];
export type AccountState = (typeof ACCOUNT_STATES)[number];
export type ContainmentState = HostState | AccountState;
export type ProofKind = (typeof PROOF_KINDS)[number];
export type SubjectKind = (typeof SUBJECT_KINDS)[number];

/** The state a subject is in before any analyst has recorded one. */
export const INITIAL_STATE: Readonly<Record<SubjectKind, ContainmentState>> = {
  host: "not-contained",
  account: "at-risk",
};

export const NAME_MAX = 200;
export const NOTE_MAX = 2000;
export const PROOF_REF_MAX = 500;
/** Generous: a busy case records a few hundred changes. A hard ceiling only stops a runaway client. */
export const CHANGES_PER_CASE_MAX = 20_000;

const stateSchema = z.enum([...new Set<string>([...HOST_STATES, ...ACCOUNT_STATES])] as [
  string,
  ...string[],
]);

const proofSchema = z.object({
  kind: z.enum(PROOF_KINDS),
  ref: z.string().min(1).max(PROOF_REF_MAX),
});

const changeSchema = z.object({
  id: z.string().min(1),
  kind: z.enum(SUBJECT_KINDS),
  name: z.string().min(1).max(NAME_MAX),
  from: stateSchema,
  to: stateSchema,
  note: z.string().max(NOTE_MAX),
  proof: proofSchema.optional(),
  analyst: z.string().min(1),
  at: z.string().min(1),
});

const fileSchema = z.object({
  version: z.literal(1),
  changes: z.array(changeSchema),
});

export type ContainmentProof = z.infer<typeof proofSchema>;
export type ContainmentChange = z.infer<typeof changeSchema> & {
  from: ContainmentState;
  to: ContainmentState;
};

/** What a caller supplies; the store fills in id, from and at inside the write queue. */
export interface ContainmentChangeInput {
  kind: SubjectKind;
  name: string;
  to: ContainmentState;
  note: string;
  proof?: ContainmentProof;
  analyst: string;
}

/** Thrown for a change the current state does not allow; the route answers 400 with the message. */
export class ContainmentTransitionError extends Error {}

export function statesFor(kind: SubjectKind): readonly ContainmentState[] {
  return kind === "host" ? HOST_STATES : ACCOUNT_STATES;
}

/** The key two spellings of one subject share: hosts are keyed by the caller (alias-aware), accounts here. */
export function accountKey(name: string): string {
  return name.trim().toLowerCase();
}

export class ContainmentStore {
  constructor(private readonly cases: Pick<CaseStore, "stateDir">) {}

  private readonly appendQueue = new Map<string, Promise<unknown>>();

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "containment.json");
  }

  // Run `job` after every append already queued for this case; the chain itself never rejects.
  private enqueue<T>(caseId: string, job: () => Promise<T>): Promise<T> {
    const prior = this.appendQueue.get(caseId) ?? Promise.resolve();
    const run = prior.then(job, job);
    this.appendQueue.set(
      caseId,
      run.catch(() => undefined),
    );
    return run;
  }

  async load(caseId: string): Promise<ContainmentChange[]> {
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
        `containment.json for case ${caseId} is not valid JSON; it was left untouched so no analyst record is lost`,
      );
    }
    const parsed = fileSchema.safeParse(json);
    if (!parsed.success) {
      throw new Error(
        `containment.json for case ${caseId} does not match the containment schema and was left untouched: ${parsed.error.message}`,
      );
    }
    return parsed.data.changes as ContainmentChange[];
  }

  /**
   * Append one change. `currentOf` maps the loaded log to the subject's current state; it runs INSIDE
   * the queue so two analysts recording at once each see the other's change as their `from`.
   * Re-recording the same state is refused, except `verified-clean`: a re-verification after a
   * recurrence starts a new interval.
   */
  async append(
    caseId: string,
    input: ContainmentChangeInput,
    currentOf: (changes: readonly ContainmentChange[]) => ContainmentState | null,
  ): Promise<{ change: ContainmentChange; changes: ContainmentChange[] }> {
    if (!statesFor(input.kind).includes(input.to)) {
      throw new ContainmentTransitionError(`"${input.to}" is not a ${input.kind} containment state`);
    }
    return this.enqueue(caseId, async () => {
      const prior = await this.load(caseId);
      if (prior.length >= CHANGES_PER_CASE_MAX) {
        throw new ContainmentTransitionError(
          `this case already holds ${CHANGES_PER_CASE_MAX} containment changes; no more can be recorded`,
        );
      }
      const current = currentOf(prior);
      if (current === input.to && input.to !== "verified-clean") {
        throw new ContainmentTransitionError(`${input.name} is already recorded as "${input.to}"`);
      }
      const change = changeSchema.parse({
        id: randomUUID(),
        kind: input.kind,
        name: input.name,
        from: current ?? INITIAL_STATE[input.kind],
        to: input.to,
        note: input.note,
        ...(input.proof ? { proof: input.proof } : {}),
        analyst: input.analyst,
        at: new Date().toISOString(),
      }) as ContainmentChange;
      const changes = [...prior, change];
      await atomicWrite(this.path(caseId), JSON.stringify({ version: 1, changes }, null, 2));
      return { change, changes };
    });
  }
}
