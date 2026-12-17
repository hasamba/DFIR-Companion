import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";
import { inBusyPeriod, type BusyPeriod } from "./synthBusyPeriod.js";
import type { SelectionClass } from "./ai/synthSelectClass.js";

/**
 * Reserved synthesis seats for suspicious cloud sign-ins OUTSIDE the busiest period (#3733).
 *
 * The #3708 share keeps the attack burst in the prompt, but initial access often happens before it:
 * a password spray, or the first sign-in from the attacker's address, hours earlier. On a large cloud
 * case those rows competed for what the burst left and could be cut, so the model described the attack
 * but not how it started. This module picks a small, capped set of them.
 *
 * A CANDIDATE is a cloud identity sign-in row (Entra / M365 sign-in log, UAL UserLoggedIn /
 * UserLoginFailed, AWS ConsoleLogin — by the row's own first raw record, so an endpoint, firewall or
 * derived pattern row never qualifies), graded Medium or higher, dated, and outside the busy period.
 * Product decision (#3733): only the suspicious ones; a routine Low sign-in takes no seat.
 *
 * ORDER. One row per distinct account + source address pair, its earliest row; pairs earliest first,
 * so a spray of 500 failures takes a few seats, not 500, and the start of the spray comes first. A pair
 * a row already on the prompt shows (pinned, anchor, burst, account or operation seat) takes none.
 *
 * Reads only the rows it is given — the scoped forensic timeline, never the super-timeline
 * (CLAUDE.md §7). Pure.
 */

/** Share of the prompt cap reserved for out-of-burst sign-in seats (before the ceiling). */
export const SIGNIN_SEAT_FRACTION = 0.03;
/** Hard ceiling on out-of-burst sign-in seats per prompt. */
export const SIGNIN_SEAT_MAX = 20;

/** Seats reserved for out-of-burst sign-ins at a prompt cap of `max`: at least 1, at most 20. */
export function signInSeatCap(max: number): number {
  if (!(max > 0)) return 0;
  return Math.min(SIGNIN_SEAT_MAX, Math.max(1, Math.floor(max * SIGNIN_SEAT_FRACTION)));
}

// Sign-in log sources: every authentication row they carry is a sign-in.
const SIGNIN_SOURCES: ReadonlySet<string> = new Set(["m365-signin", "entra-signin"]);
// Audit-log sources where only named operations are sign-ins.
const SIGNIN_OPERATIONS: Readonly<Record<string, ReadonlySet<string>>> = {
  "m365-ual": new Set(["userloggedin", "userloginfailed"]),
  "aws-cloudtrail": new Set(["consolelogin"]),
};

/** Whether a row is a cloud identity sign-in, by its own first raw record. */
export function isCloudSignIn(e: ForensicEvent): boolean {
  const c = e.canonical;
  const source = c?.evidence?.rawRecords?.[0]?.source ?? "";
  if (SIGNIN_SOURCES.has(source)) return c?.event?.category === "authentication";
  const ops = SIGNIN_OPERATIONS[source];
  return !!ops && ops.has((c?.event?.action ?? "").trim().toLowerCase());
}

/** `<account>|<address>` for a cloud sign-in row, or null when the row names no account. */
export function signInPairKey(e: ForensicEvent): string | null {
  if (!isCloudSignIn(e)) return null;
  const c = e.canonical;
  const account = (c?.account?.name || c?.actor?.name || c?.actor?.id || "").trim().toLowerCase();
  if (!account) return null;
  const address = (c?.network?.source?.address ?? "").trim().toLowerCase();
  return `${account}|${address}`;
}

/** The pair keys `rows` already show. */
export function signInPairKeys(rows: Iterable<ForensicEvent>): Set<string> {
  const keys = new Set<string>();
  for (const e of rows) {
    const key = signInPairKey(e);
    if (key !== null) keys.add(key);
  }
  return keys;
}

const suspicious = (e: ForensicEvent): boolean =>
  (SEVERITY_RANK as Record<string, number>)[e.severity] <= SEVERITY_RANK.Medium;

/**
 * One row per account + address pair not in `shown`: suspicious cloud sign-ins outside the period,
 * each pair's earliest row, pairs earliest first (then id). Deterministic.
 */
export function outOfBurstSignIns(
  events: readonly ForensicEvent[],
  period: BusyPeriod,
  shown: ReadonlySet<string> = new Set(),
): ForensicEvent[] {
  const first = new Map<string, ForensicEvent>();
  for (const e of events) {
    if (!suspicious(e) || Number.isNaN(Date.parse(e.timestamp)) || inBusyPeriod(e, period)) continue;
    const key = signInPairKey(e);
    if (key === null || shown.has(key)) continue;
    const prev = first.get(key);
    if (!prev || byEventTime(e, prev) < 0 || (byEventTime(e, prev) === 0 && e.id < prev.id))
      first.set(key, e);
  }
  return [...first.values()].sort((a, b) => byEventTime(a, b) || a.id.localeCompare(b.id));
}

// Overflow (#3733): seat the out-of-burst sign-ins whose pair no kept row shows; the seats a shown
// pair leaves go back to the next-ranked anchors, so the anchors lose only what the sign-ins use.
export function seatSignIns(
  events: readonly ForensicEvent[],
  ranked: readonly ForensicEvent[],
  kept: Map<string, SelectionClass>,
  signIns: readonly ForensicEvent[],
  max: number,
): void {
  const shown = signInPairKeys(events.filter((e) => kept.has(e.id)));
  let unused = 0;
  for (const e of signIns) {
    const key = signInPairKey(e);
    if (kept.has(e.id) || (key !== null && shown.has(key))) unused++;
    else if (kept.size < max) kept.set(e.id, "signin");
  }
  for (const e of ranked) {
    if (unused <= 0 || kept.size >= max) break;
    if (kept.has(e.id)) continue;
    kept.set(e.id, "anchor");
    unused--;
  }
}
