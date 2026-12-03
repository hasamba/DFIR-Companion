// Open collection requests for the handoff brief and the "since handoff" list (#3239).
//
// An open request (an actionable collect directive on a next step or an open key question,
// collectSatisfaction.ts) is UNSATISFIED until a forensic row imported after it was issued, on its
// host, matches its source. The brief lists the unsatisfied ones; a checkpoint keeps them, and a
// later row that satisfies one — imported after the handoff — is a collection that "arrived".
//
// PURE apart from the caller-supplied row reader. The read is BOUNDED: only the stored host
// spellings that are the target's machine (shortHost + sameMachine, the same rule
// collectSatisfiedBy applies) are read, each spelling once for every target on it, and a spelling's
// read stops as soon as all its targets are satisfied. Worst case: a target that stays unsatisfied
// reads every forensic row of its host. Forensic timeline only — the super-timeline is never read.

import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import {
  collectSatisfiedBy,
  eventImportSeq,
  openCollectTargets,
  type OpenCollectTarget,
} from "./collectSatisfaction.js";
import { hostPart, shortHost } from "./iocAnchors.js";
import { sameMachine } from "./correlateHost.js";
import type { BaselineCollection } from "./handoffCheckpoint.js";

export type CollectTarget = Pick<
  OpenCollectTarget,
  "key" | "host" | "source" | "from" | "summary" | "question" | "issuedAfterImportSeq"
>;

export interface CollectRowReader {
  /** Every distinct forensic host as stored. */
  hosts(): Promise<readonly string[]>;
  /** The forensic rows stored under exactly this host spelling, in batches. */
  rows(host: string): AsyncIterable<readonly ForensicEvent[]>;
}

export interface CollectScanResult {
  satisfied: boolean;
  seenSeq: number;
}

function spellingsFor(
  target: CollectTarget,
  hosts: readonly string[],
  distinct?: ReadonlySet<string>,
): string[] {
  const short = shortHost(target.host);
  const part = hostPart(target.host);
  return hosts.filter((h) => !!h && shortHost(h) === short && sameMachine(hostPart(h), part, distinct));
}

/**
 * For each target: is it satisfied by the rows now, and the highest import sequence seen on its
 * host's rows. Targets with no stamp are never satisfied (collectSatisfiedBy) unless the caller
 * supplies one. `signal` stops the read early (the client left); the answer is then partial.
 */
export async function scanCollectTargets(
  targets: readonly CollectTarget[],
  reader: CollectRowReader,
  distinct?: ReadonlySet<string>,
  signal?: AbortSignal,
): Promise<Map<string, CollectScanResult>> {
  const result = new Map<string, CollectScanResult>(
    targets.map((t) => [t.key, { satisfied: false, seenSeq: 0 }]),
  );
  if (!targets.length) return result;
  const hosts = await reader.hosts();
  const bySpelling = new Map<string, CollectTarget[]>();
  for (const t of targets)
    for (const h of spellingsFor(t, hosts, distinct)) bySpelling.set(h, [...(bySpelling.get(h) ?? []), t]);
  for (const [spelling, onHost] of bySpelling) {
    for await (const rows of reader.rows(spelling)) {
      if (signal?.aborted) return result;
      // A row still waiting for the tagger may yet be demoted out of the forensic timeline: it neither
      // satisfies a request nor raises the bar a later arrival must clear (#2909 gradePending).
      const batch = rows.filter((e) => !e.gradePending);
      for (const t of onHost) {
        const r = result.get(t.key)!;
        for (const e of batch) {
          const seq = eventImportSeq(e.id);
          if (seq !== undefined && seq > r.seenSeq) r.seenSeq = seq;
        }
        if (!r.satisfied && collectSatisfiedBy(t as OpenCollectTarget, batch, distinct).length)
          r.satisfied = true;
      }
      if (onHost.every((t) => result.get(t.key)!.satisfied)) break;
    }
  }
  return result;
}

/** The open requests no row satisfies yet, each with the host sequence seen at this moment. */
export async function unsatisfiedCollections(
  state: Pick<InvestigationState, "nextSteps" | "keyQuestions">,
  reader: CollectRowReader,
  distinct?: ReadonlySet<string>,
  signal?: AbortSignal,
): Promise<BaselineCollection[]> {
  const targets = openCollectTargets(state);
  const scanned = await scanCollectTargets(targets, reader, distinct, signal);
  return targets
    .filter((t) => !scanned.get(t.key)?.satisfied)
    .map((t) => ({
      key: t.key,
      host: t.host,
      source: t.source,
      summary: t.summary,
      from: t.from,
      ...(t.question ? { question: t.question } : {}),
      ...(t.issuedAfterImportSeq !== undefined ? { issuedAfterImportSeq: t.issuedAfterImportSeq } : {}),
      seenSeq: scanned.get(t.key)?.seenSeq ?? 0,
    }));
}

/**
 * The checkpoint's requests that a row imported AFTER the handoff now satisfies: the bar is the
 * later of the request's own stamp and the highest sequence its host held at publish, so a row the
 * case already had then can never read as an arrival.
 */
export async function arrivedCollections(
  baseline: readonly BaselineCollection[],
  reader: CollectRowReader,
  distinct?: ReadonlySet<string>,
  signal?: AbortSignal,
): Promise<BaselineCollection[]> {
  const targets = baseline.map((c) => ({
    ...c,
    issuedAfterImportSeq: Math.max(c.issuedAfterImportSeq ?? 0, c.seenSeq ?? 0),
  }));
  const scanned = await scanCollectTargets(targets, reader, distinct, signal);
  return baseline.filter((c) => scanned.get(c.key)?.satisfied);
}

/** A reader over rows already in memory (the cockpit holds the whole forensic timeline). */
export function inMemoryRowReader(events: readonly ForensicEvent[]): CollectRowReader {
  return {
    hosts: async () => [...new Set(events.map((e) => e.asset ?? "").filter(Boolean))],
    rows: async function* (host: string) {
      yield events.filter((e) => e.asset === host);
    },
  };
}
