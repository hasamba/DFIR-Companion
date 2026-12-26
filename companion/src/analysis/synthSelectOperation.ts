import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";
import type { SelectionClass } from "./ai/synthSelectClass.js";
import type { KeptAnchors } from "./synthBusyPeriod.js";
import { spreadRows, type HourSpread } from "./synthHourSpread.js";

/**
 * One synthesis seat per distinct CLOUD AUDIT operation (#2585).
 *
 * On a cloud audit timeline over the prompt budget, a flood of one operation (hundreds of High
 * "Consent to application" rows) used to take every seat, so the one Set-Mailbox forwarding change
 * or New-InboxRule never reached the model. The rarity and burst fills key on the description,
 * which a cloud row's actor/target/IP text defeats. The operation the importer itself read is the
 * stable key: `canonical.event.action` on the row's own audit-log envelope.
 *
 * Scope (product decisions on #2585 and #3732): Microsoft 365 / Entra / Exchange unified audit, AWS
 * CloudTrail, GCP audit and the Azure Activity log. Every other row has no key, so an endpoint case
 * selects exactly as before. Azure keys on the operation name (`operationName`) lower-cased, so the
 * upper-case export spelling is the same operation; cross-export copies are folded before selection
 * (#3708), so one operation exported twice is still one candidate.
 */

/** Share of the prompt cap reserved for one row per distinct cloud operation not already seated. */
export const BUDGET_CLOUD_OPERATION = 0.12;

// The audit logs whose envelope's `event.action` is the importer's operation name, by family. A row
// counts only when its envelope's FIRST raw record is one of these: a correlate merge keeps the
// winner's pointers first and the winner's `event.action`, so the two always describe one record.
const AUDIT_SOURCE_FAMILY: Readonly<Record<string, string>> = {
  "m365-ual": "m365", // UAL rows, Exchange cmdlets and Entra audit in UAL shape
  "entra-audit": "m365", // the Graph-shaped Entra audit export
  "aws-cloudtrail": "aws",
  "gcp-audit": "gcp",
  "azure-activity": "azure", // #3732: activity-operation, logging-change and storage-key-list rows
};

// Summary rows DERIVED from those logs cite the same source but are not one operation each
// (mailboxChain.ts, entraPrivilegePath.ts, gcpServiceAccountJoin.ts, azureComputeRow.ts / azureVmssComputeRow.ts); their
// "omitted" rows are cap notes.
const DERIVED_EVENT_TYPES: ReadonlySet<string> = new Set([
  "mailbox-chain",
  "privilege-path",
  "service-account-join",
  "compute-lifecycle",
]);

/** `<family>|<operation>` for a cloud audit row, or null for every other row. */
export function cloudOperationKey(e: ForensicEvent): string | null {
  const c = e.canonical;
  const family = AUDIT_SOURCE_FAMILY[c?.evidence?.rawRecords?.[0]?.source ?? ""];
  if (!c || !family || DERIVED_EVENT_TYPES.has(c.event.type ?? "")) return null;
  // Entra writes both "Add user" and "Add user." for one activity.
  const op = (c.event.action ?? "").trim().replace(/\.$/, "").toLowerCase();
  if (!op || op === "omitted") return null;
  return `${family}|${op}`;
}

/** Seats for missing operations at this cap: the share, at least one, never more than are missing. */
export function operationShare(max: number, missing: number): number {
  if (missing <= 0) return 0;
  return Math.min(missing, Math.max(1, Math.floor(max * BUDGET_CLOUD_OPERATION)));
}

const sevRank = (e: ForensicEvent): number => (SEVERITY_RANK as Record<string, number>)[e.severity] ?? 9;

// Highest severity, then earliest, then id: the row that best stands for its operation.
const byRepresentative = (a: ForensicEvent, b: ForensicEvent): number =>
  sevRank(a) - sevRank(b) || byEventTime(a, b) || a.id.localeCompare(b.id);

/**
 * One representative per cloud operation that `represented` does not already cover, in seat
 * priority order: highest severity first, then earliest, then the key. Deterministic.
 */
export function missingOperations(
  events: readonly ForensicEvent[],
  represented: (key: string) => boolean,
): ForensicEvent[] {
  const best = new Map<string, ForensicEvent>();
  for (const e of events) {
    const key = cloudOperationKey(e);
    if (key === null || represented(key)) continue;
    const prev = best.get(key);
    if (!prev || byRepresentative(e, prev) < 0) best.set(key, e);
  }
  return [...best.values()].sort(byRepresentative);
}

/** The operation keys of `events` (rows with no key are skipped). */
export function operationKeys(events: Iterable<ForensicEvent>): Set<string> {
  const keys = new Set<string>();
  for (const e of events) {
    const key = cloudOperationKey(e);
    if (key !== null) keys.add(key);
  }
  return keys;
}

/**
 * Up to `n` anchors that may give up their seat to a missing operation: cloud rows whose operation
 * keeps another seated anchor. Walked from the LOWEST-ranked end of `rankedAnchors` (best first), and
 * the count drops as each is taken, so the last anchor of an operation is never chosen. An endpoint
 * anchor has no operation, so it is never a repeat and never chosen.
 */
export function repeatedCloudAnchors(
  rankedAnchors: readonly ForensicEvent[],
  n: number,
  keep?: (e: ForensicEvent) => boolean, // #3708: never chosen, but still counts as its operation's seat
): ForensicEvent[] {
  if (n <= 0) return [];
  const perOp = new Map<string, number>();
  for (const e of rankedAnchors) {
    const key = cloudOperationKey(e);
    if (key !== null) perOp.set(key, (perOp.get(key) ?? 0) + 1);
  }
  const out: ForensicEvent[] = [];
  for (let i = rankedAnchors.length - 1; i >= 0 && out.length < n; i--) {
    const key = cloudOperationKey(rankedAnchors[i]);
    if (key === null || (perOp.get(key) ?? 0) < 2 || keep?.(rankedAnchors[i])) continue;
    perOp.set(key, (perOp.get(key) ?? 0) - 1);
    out.push(rankedAnchors[i]);
  }
  return out;
}

/** Overflow rank of the anchors: severest, then rarest, then earliest. The tail is dropped first. */
export function anchorRank(
  rarityOf?: (e: ForensicEvent) => number,
): (a: ForensicEvent, b: ForensicEvent) => number {
  return (a, b) => sevRank(a) - sevRank(b) || (rarityOf ? rarityOf(b) - rarityOf(a) : 0) || byEventTime(a, b);
}

/**
 * Overflow (#2585): swap the lowest-ranked REPEATED cloud anchors for the cloud operations no kept
 * row shows, one for one, up to the operation share. Endpoint anchors are never repeats. The kept
 * size does not change, so the command seats and earliest reserve are filled exactly as before.
 *
 * `held.reserved` (#3708: Critical + the busy period's share; #4148: the hour spread) is never swapped
 * out. The spread's seats come out of the ranked fill, which can hold the repeats this swap needs, so
 * the operations keep as many seats as `held.unspread` would give them: the lowest-ranked endpoint
 * anchor gives way instead. Mutates `kept`.
 */
export function swapInOperations(
  events: readonly ForensicEvent[],
  keptAnchors: readonly ForensicEvent[],
  kept: Map<string, SelectionClass>,
  max: number,
  shownOperations?: ReadonlySet<string>,
  held?: { reserved: ReadonlySet<string>; unspread?: KeptAnchors } | null,
): void {
  const shown = operationKeys(keptAnchors);
  const missing = missingOperations(events, (k) => shown.has(k) || !!shownOperations?.has(k));
  const want = operationShare(max, missing.length);
  const isHeld = (e: ForensicEvent): boolean => !!held?.reserved.has(e.id);
  const out = repeatedCloudAnchors(keptAnchors, want, isHeld);
  const before = held?.unspread;
  const owed = before
    ? repeatedCloudAnchors(before.anchors, want, (e) => before.reserved.has(e.id)).length - out.length
    : 0;
  if (owed > 0)
    out.push(
      ...keptAnchors
        .filter((e) => !isHeld(e) && cloudOperationKey(e) === null)
        .slice(-owed)
        .reverse(),
    );
  out.forEach((e, i) => {
    kept.delete(e.id);
    kept.set(missing[i].id, "operation");
  });
}

/**
 * Normal path (#2585): un-claim up to `n` REPEATED cloud anchors, lowest-ranked first, when the anchors
 * leave less free room than the operation seats need. With a `spread` (#4148) the best-ranked anchor of
 * each hour stays; hours widen until `n` anchors can still go, so the operation seats lose nothing.
 * Mutates `classOf`; false when none could go.
 */
export function displaceRepeatedAnchors(
  events: readonly ForensicEvent[],
  classOf: Map<string, SelectionClass>,
  n: number,
  rarityOf?: (e: ForensicEvent) => number,
  spread?: HourSpread,
): boolean {
  const anchors = events.filter((e) => classOf.get(e.id) === "anchor").sort(anchorRank(rarityOf));
  const keep = spread ? hourKeepers(anchors, n, spread) : new Set<string>();
  const out = repeatedCloudAnchors(anchors, n, (e) => keep.has(e.id));
  for (const e of out) classOf.delete(e.id);
  return out.length > 0;
}

/**
 * The repeated cloud anchors to keep because no other anchor shows their hour (#4148). An operation
 * always keeps one of its rows, so `repeats - operations` rows can go at most, and `n` of those must
 * stay free to go: hours widen until they are.
 */
export function hourKeepers(
  anchors: readonly ForensicEvent[],
  n: number,
  spread: HourSpread,
): ReadonlySet<string> {
  const perOp = new Map<string, number>();
  for (const e of anchors) {
    const key = cloudOperationKey(e);
    if (key !== null) perOp.set(key, (perOp.get(key) ?? 0) + 1);
  }
  const fixed = anchors.filter((e) => (perOp.get(cloudOperationKey(e) ?? "") ?? 0) < 2);
  const canGo = [...perOp.values()].reduce((sum, rows) => sum + rows - 1, 0);
  return new Set(spreadRows(anchors, fixed, canGo - n, spread, false).map((e) => e.id));
}

/** How many distinct cloud operations in `pool` have no row in `shown` — the analyst disclosure. */
export function unsentOperationCount(pool: readonly ForensicEvent[], shown: ReadonlySet<string>): number {
  const all = new Set<string>();
  const sent = new Set<string>();
  for (const e of pool) {
    const key = cloudOperationKey(e);
    if (key === null) continue;
    all.add(key);
    if (shown.has(e.id)) sent.add(key);
  }
  return all.size - sent.size;
}

/** The two outcomes #3824 balances; every other outcome word ("partial", "unknown") is neither. */
export type CloudOutcome = "success" | "failure";

/** A cloud audit row's outcome, or null when it has no operation key or names neither outcome. */
export function cloudOutcome(e: ForensicEvent): CloudOutcome | null {
  if (cloudOperationKey(e) === null) return null;
  const o = (e.canonical?.event?.outcome ?? "").trim().toLowerCase();
  if (o === "success" || o === "succeeded") return "success";
  if (o === "failure" || o === "failed" || o === "denied" || o === "error") return "failure";
  return null;
}

/** `<family>|<operation>|<outcome>` for a cloud audit row with a known outcome, else null. */
export function operationOutcomeKey(e: ForensicEvent): string | null {
  const outcome = cloudOutcome(e);
  return outcome === null ? null : `${cloudOperationKey(e)}|${outcome}`;
}

/** The operation-outcome keys of `events` (rows with no key are skipped). */
export function operationOutcomeKeys(events: Iterable<ForensicEvent>): Set<string> {
  const keys = new Set<string>();
  for (const e of events) {
    const key = operationOutcomeKey(e);
    if (key !== null) keys.add(key);
  }
  return keys;
}

export interface OutcomeSwap {
  /** The best row of the outcome no seated row shows. */
  add: ForensicEvent;
  /** A seated row of the same operation that may give its seat, or null when none can. */
  give: ForensicEvent | null;
}

const OUTCOMES: readonly CloudOutcome[] = ["success", "failure"];

/**
 * #3824: an operation with BOTH outcomes in `events` whose seated rows (plus `shown`, the keys a
 * pinned row already shows) show only one of them. A Run Command flood that mostly succeeded reached
 * the model as its failed rows only — the failure pattern is the rarer one, and the overflow ranking
 * (severity, then rarity) seats rare rows first — so the model concluded the path failed. For each
 * such operation: the best row of the missing outcome, and the weakest seated row of the operation
 * that `canGive` allows, when the operation keeps another seat. An operation with no seated row is
 * the operation reserve's job, not this one. Deterministic, in seat priority order.
 */
export function outcomeSwaps(
  events: readonly ForensicEvent[],
  seated: ReadonlySet<string>,
  canGive: (e: ForensicEvent) => boolean,
  shown: ReadonlySet<string> = new Set(),
): OutcomeSwap[] {
  const best = new Map<string, ForensicEvent>();
  const seatedRows = new Map<string, ForensicEvent[]>();
  const shownKeys = new Set(shown);
  for (const e of events) {
    const key = operationOutcomeKey(e);
    if (key === null) continue;
    const prev = best.get(key);
    if (!prev || byRepresentative(e, prev) < 0) best.set(key, e);
    if (!seated.has(e.id)) continue;
    shownKeys.add(key);
    const op = cloudOperationKey(e) as string;
    seatedRows.set(op, [...(seatedRows.get(op) ?? []), e]);
  }
  const swaps: OutcomeSwap[] = [];
  for (const op of new Set([...best.keys()].map((k) => k.slice(0, k.lastIndexOf("|"))))) {
    const keys = OUTCOMES.map((o) => `${op}|${o}`);
    const missing = keys.filter((k) => best.has(k) && !shownKeys.has(k));
    // Both outcomes must exist (in the pool or on a pinned row) and exactly one be unshown.
    if (missing.length !== 1 || keys.some((k) => !best.has(k) && !shown.has(k))) continue;
    const rows = seatedRows.get(op) ?? [];
    const givers = rows.length >= 2 ? rows.filter(canGive).sort(byRepresentative) : [];
    swaps.push({ add: best.get(missing[0]) as ForensicEvent, give: givers.at(-1) ?? null });
  }
  return swaps.sort((a, b) => byRepresentative(a.add, b.add));
}

/**
 * Apply `outcomeSwaps` to `kept` (#3824). The missing outcome's row takes, in order: the seat of a
 * same-operation row `canGive` allows; else a repeated cloud anchor's (lowest-ranked first in
 * `rankAnchors()`, built only when needed; never the only seated row of its operation's outcome);
 * else a free seat under `max`. When none is there the operation stays one-sided. Mutates `kept`.
 */
export function balanceOperationOutcomes(
  events: readonly ForensicEvent[],
  kept: Map<string, SelectionClass>,
  max: number,
  rankAnchors: () => readonly ForensicEvent[],
  canGive: (e: ForensicEvent) => boolean,
  shown?: ReadonlySet<string>,
  freeFirst = false, // the normal path: a free seat before any seated row gives one up
): void {
  const found = outcomeSwaps(events, new Set(kept.keys()), canGive, shown);
  if (!found.length) return;
  const free = freeFirst ? Math.max(0, max - kept.size) : 0;
  const swaps = found.map((s, i) => (i < free ? { ...s, give: null } : s));
  const rankedAnchors = swaps.slice(free).every((s) => s.give) ? [] : rankAnchors();
  const perOutcome = new Map<string, number>();
  for (const e of rankedAnchors) {
    const key = operationOutcomeKey(e);
    if (key !== null) perOutcome.set(key, (perOutcome.get(key) ?? 0) + 1);
  }
  const given = new Set(swaps.flatMap((s) => (s.give ? [s.give.id] : [])));
  const spare = repeatedCloudAnchors(
    rankedAnchors,
    swaps.slice(free).filter((s) => !s.give).length,
    (e) => given.has(e.id) || !canGive(e) || perOutcome.get(operationOutcomeKey(e) ?? "") === 1,
  );
  let next = 0;
  for (const [i, s] of swaps.entries()) {
    const give = i < free ? null : (s.give ?? spare[next++] ?? null);
    if (give) kept.delete(give.id);
    else if (kept.size >= max) continue;
    kept.set(s.add.id, "operation");
  }
}

/** Rows per outcome of one cloud operation (an aggregated row counts its `count`). */
export interface OutcomeCounts {
  success: number;
  failure: number;
}

/** #3824: per operation key, the outcome counts of every operation with BOTH outcomes in `events`. */
export function mixedOutcomeCounts(events: readonly ForensicEvent[]): Map<string, OutcomeCounts> {
  const all = new Map<string, OutcomeCounts>();
  for (const e of events) {
    const outcome = cloudOutcome(e);
    if (outcome === null) continue;
    const op = cloudOperationKey(e) as string;
    const prev = all.get(op) ?? { success: 0, failure: 0 };
    all.set(op, { ...prev, [outcome]: prev[outcome] + Math.max(1, e.count ?? 1) });
  }
  return new Map([...all].filter(([, c]) => c.success > 0 && c.failure > 0));
}

/** The prompt tag for a row whose operation has both outcomes in scope, else "". */
export function outcomeCountTag(e: ForensicEvent, counts: ReadonlyMap<string, OutcomeCounts>): string {
  const c = counts.get(cloudOperationKey(e) ?? "");
  return c ? `this operation in scope: ${c.success} success, ${c.failure} failure` : "";
}
