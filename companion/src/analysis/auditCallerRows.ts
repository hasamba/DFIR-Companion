// Linux audit records of one action from different caller addresses (#4190). The importer's key names
// the machine, record type, account, program and result but not the address, so guesses from sixty
// addresses, or an intruder's good sign-in after the owner's, became one row that named one of them.
//
// Each address gets a row of its own, up to a limit for one action and a budget for the whole import.
// Above either, one row counts the addresses and names no single one as the source. The budget keeps a
// guessing attack on many accounts from filling the row limit and pushing the good sign-ins out.
//
// It works on the row's finished `aggKey`, after the record check, so a conflicting record and a long
// key stay apart. It must run before the aggregation. The caller is the row's own label address, which
// the mapper stores only for a record with a usable `addr`: a connection's destination is not a caller.

import { boundedTextTo } from "./aggKey.js";
import type { CanonicalEventEnvelope } from "./canonicalEvent.js";
import { LABEL_ADDRESSES_MAX, type LabelAddress } from "./canonicalLabelAddresses.js";
import { cleanIp, type MappedEvent } from "./siemImport.js";
import { SEVERITY_RANK } from "./stateTypes.js";

/** One action keeps a row per caller address up to this many. */
const CALLER_ROWS_MAX = 10;
/** Rows above Info the split may make in one import; past it the limit above goes down, to 1. */
const CALLER_ROWS_BUDGET = 500;

const ADDRESSES_SHOWN = 5;
const DESCRIPTION_MAX = 600; // the mapper's own
const HEAD_MIN = 64;
const ADDR_MARK = " | addr=";
// `<address> (from <host name>)`, up to the next part the mapper or the record check writes.
const ADDR_VALUE_RE = /^\S+(?: \(from .*?(?:\)(?= term=| key=| @ | \[|$)|$))?/;

/** The callers of one key, in the order of their first record, and whether a row of it is above Info. */
interface KeyCallers {
  callers: string[];
  aboveInfo: boolean;
}

/** What every member of a counted row says about its callers. */
interface CountedCallers {
  text: string;
  labels: LabelAddress[];
}

const callerOf = (row: MappedEvent): string => row.canonical?.labelAddresses?.[0]?.address ?? "";

function callersByKey(rows: readonly MappedEvent[]): Map<string, KeyCallers> {
  const keys = new Map<string, { firstSeen: Map<string, string>; aboveInfo: boolean }>();
  for (const row of rows) {
    const caller = callerOf(row);
    if (!caller) continue;
    const key = keys.get(row.aggKey) ?? { firstSeen: new Map<string, string>(), aboveInfo: false };
    const time = row.timestamp || "~"; // a record with no time comes last
    const known = key.firstSeen.get(caller);
    if (known === undefined || time < known) key.firstSeen.set(caller, time);
    key.aboveInfo ||= SEVERITY_RANK[row.severity] < SEVERITY_RANK.Info;
    keys.set(row.aggKey, key);
  }
  // By time, then address: the text must not depend on the order of the lines.
  const byFirstSeen = (a: [string, string], b: [string, string]): number =>
    a[1].localeCompare(b[1]) || a[0].localeCompare(b[0]);
  return new Map(
    [...keys].map(([key, { firstSeen, aboveInfo }]) => [
      key,
      { callers: [...firstSeen].sort(byFirstSeen).map(([caller]) => caller), aboveInfo },
    ]),
  );
}

/** The most rows one key may keep, so that the split stays inside the budget. */
function rowsPerKey(keys: Iterable<KeyCallers>): number {
  const counts = [...keys].filter((k) => k.aboveInfo).map((k) => k.callers.length);
  const made = (limit: number): number => counts.reduce((sum, n) => sum + (n <= limit ? n : 1), 0);
  let limit = CALLER_ROWS_MAX;
  while (limit > 1 && made(limit) > CALLER_ROWS_BUDGET) limit -= 1;
  return limit;
}

function countedCallers(callers: readonly string[]): CountedCallers {
  const more = callers.length - ADDRESSES_SHOWN;
  const shown = [...callers.slice(0, ADDRESSES_SHOWN), ...(more > 0 ? [`+${more} more`] : [])];
  return {
    text: ` | from ${callers.length} different addresses (${shown.join(", ")})`,
    labels: callers.slice(0, LABEL_ADDRESSES_MAX).map((address) => ({ address, role: "source" })),
  };
}

/** The row's text with the counted addresses in place of its own address and that address's name. */
function countedText(description: string, caller: string, text: string): string {
  // The LAST mark: an account name comes before it and can hold the same words.
  const mark = description.lastIndexOf(ADDR_MARK);
  const value = mark < 0 ? "" : description.slice(mark + ADDR_MARK.length);
  const own = ADDR_VALUE_RE.exec(value)?.[0] ?? "";
  // A very long account name pushes the address out of the text; the count then goes at the end.
  const found = cleanIp(own.split(" ")[0]) === caller;
  const head = found ? description.slice(0, mark) : description;
  const tail = found ? value.slice(own.length) : "";
  return boundedTextTo(head, Math.max(HEAD_MIN, DESCRIPTION_MAX - text.length - tail.length)) + text + tail;
}

/** The envelope with every caller as a label, and without the one network source and its provenance. */
function countedEnvelope(canonical: CanonicalEventEnvelope, labels: LabelAddress[]): CanonicalEventEnvelope {
  const { network, ...rest } = canonical;
  const { source: _oneCaller, ...others } = network ?? {};
  const fieldProvenance = Object.fromEntries(
    Object.entries(canonical.fieldProvenance).filter(([path]) => !path.startsWith("network.source.")),
  );
  return {
    ...rest,
    ...(Object.keys(others).length ? { network: others } : {}),
    labelAddresses: labels,
    fieldProvenance,
  };
}

/**
 * The mapped audit rows, in their order, keyed by caller address, or counted where one action has too
 * many callers. A counted row's text and addresses go on EVERY member, since a more severe member
 * replaces the text the row shows. A row without a caller address is returned as it is.
 *
 * `batch` is for a reader that cannot hold a whole import: each batch counts for itself, so a later one
 * gets its own counted row instead of joining a row whose text says an older number.
 */
export function splitByCallerAddress(rows: readonly MappedEvent[], batch = 0): MappedEvent[] {
  const keys = callersByKey(rows);
  const limit = rowsPerKey(keys.values());
  const counted = new Map(
    [...keys]
      .filter(([, { callers }]) => callers.length > limit)
      .map(([key, { callers }]) => [key, countedCallers(callers)]),
  );
  return rows.map((row) => {
    const caller = callerOf(row);
    if (!caller || !row.canonical) return row;
    const group = counted.get(row.aggKey);
    if (!group) return { ...row, aggKey: `${row.aggKey}|${caller}` };
    const { srcIp: _oneCaller, ...rest } = row;
    return {
      ...rest,
      aggKey: `${row.aggKey}|addresses|${batch}`,
      description: countedText(row.description, caller, group.text),
      canonical: countedEnvelope(row.canonical, group.labels),
    };
  });
}
