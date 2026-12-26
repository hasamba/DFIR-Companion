// Linux audit records of one action with different addresses: the caller of a sign-in (#4190), a failed
// sign-in in an `aureport` table and the far end of a watched connection (#4194). The importer's key names
// the machine, record type, account, program and result but not the address, so guesses from sixty
// addresses, or an intruder's good sign-in after the owner's, became one row that named one of them.
//
// Each address gets a row of its own, up to a limit for one action and a budget for the whole import.
// Above either, one row counts the addresses and names no single one as the source. The budget keeps a
// guessing attack on many accounts from filling the row limit and pushing the good sign-ins out.
// Connections have a budget of their own, so a scan does not make sign-ins join.
//
// It works on the row's finished `aggKey`, after the record check, so a conflicting record and a long
// key stay apart. It must run before the aggregation. The mapper says which address a row has and what it
// means (`splitAddress`): the far end of a connection is not a caller.

import { boundedTextTo } from "./aggKey.js";
import type { CanonicalEventEnvelope } from "./canonicalEvent.js";
import { LABEL_ADDRESSES_MAX, type LabelAddress } from "./canonicalLabelAddresses.js";
import { cleanIp, type MappedEvent } from "./siemImport.js";
import { SEVERITY_RANK } from "./stateTypes.js";

/** Where an address stands: the `addr` of a record, the host column of a table, or a socket address. */
type AddressKind = "caller" | "table" | "connection";

/** A mapped audit row with the address that keeps it apart. Only this module reads it; it is not stored. */
export interface AuditRow extends MappedEvent {
  splitAddress?: { address: string; kind: AddressKind; role: Role };
}

/** One action keeps a row per address up to this many. */
const CALLER_ROWS_MAX = 10;
/** Rows above Info the split may make in one import; past it the limit above goes down, to 1. */
const CALLER_ROWS_BUDGET = 500;

const ADDRESSES_SHOWN = 5;
const DESCRIPTION_MAX = 600; // the mapper's own
const HEAD_MIN = 64;
const ADDR_MARK = " | addr=";
// A table row up to its host column. The account has no space, so its text cannot move the column.
const TABLE_ADDRESS_RE = /^(aureport: \S+ )(\S+)(?= )/;
const COUNT_LEAD: Record<AddressKind, string> = { caller: " | from ", table: " | from ", connection: " | " };
// `<address> (from <host name>)`, up to the next part the mapper or the record check writes.
const ADDR_VALUE_RE = /^\S+(?: \(from .*?(?:\)(?= term=| key=| @ | \[|$)|$))?/;

type Role = "source" | "destination";

/** The addresses of one key, in the order of their first record, and whether a row of it is above Info. */
interface KeyCallers {
  callers: string[];
  called: ReadonlySet<string>; // those this machine connected to; the others are sources
  aboveInfo: boolean;
}

/** What every member of a counted row says about its callers. */
interface CountedCallers {
  text: string;
  labels: LabelAddress[];
}

const callerOf = (row: AuditRow): string => row.splitAddress?.address ?? "";

/** True for a row the split may key or count, so a reader that works in batches must hold it. */
export const hasSplitAddress = (row: AuditRow): boolean => callerOf(row) !== "";

const CONNECT_CALLS = new Set(["connect", "42", "203"]); // by name, on x86-64 and on ARM64

/** The far end of a watched connection. Only `connect` says that this machine was the one that called. */
export function connectionAddress(address: string, syscall: string): AuditRow["splitAddress"] {
  const role = CONNECT_CALLS.has(syscall.trim().toLowerCase()) ? "destination" : "source";
  return address ? { address, kind: "connection", role } : undefined;
}

// A refused sign-in of an `aureport` table (#4194), with the event's number last if the report has one:
// account, host, terminal and program in the authentication and login reports, and the record type in the
// event report. Other reports have other columns: a refused account change has one more.
const TABLE_SIGN_IN_RE = /^(?:\S+ ){3}(?:\/\S+|\?) no(?: \d+)?$/;
const TABLE_SIGN_IN_EVENT_RE = /^\d+ USER_(?:LOGIN|AUTH|ACCT) \S+ no$/;
const FAILED_MARK = " | res=failed";

/** A refused sign-in of an `aureport` table, graded like the raw record, or undefined for another row. */
export function refusedTableSignIn(body: string):
  | (Pick<AuditRow, "description" | "severity" | "mitre" | "splitAddress" | "labelAddresses"> & {
      key: string;
    })
  | undefined {
  const hasHost = TABLE_SIGN_IN_RE.test(body);
  if (!hasHost && !TABLE_SIGN_IN_EVENT_RE.test(body)) return undefined;
  const address = hasHost ? cleanIp(body.split(" ")[1]) : "";
  return {
    description: `${`aureport: ${body}`.slice(0, DESCRIPTION_MAX - FAILED_MARK.length)}${FAILED_MARK}`,
    severity: "Medium",
    mitre: ["T1110"],
    key: address ? body.replace(/^(\S+) \S+/, "$1 <address>") : body,
    ...(address
      ? {
          splitAddress: { address, kind: "table", role: "source" },
          labelAddresses: [{ address, role: "source" }],
        }
      : {}),
  };
}

/** The addresses in the order of their first time, then by text: it must not depend on the line order. */
export function byFirstSeen(firstSeen: ReadonlyMap<string, string>): string[] {
  return [...firstSeen]
    .sort((a, b) => a[1].localeCompare(b[1]) || a[0].localeCompare(b[0]))
    .map(([address]) => address);
}

function callersByKey(rows: readonly AuditRow[]): Map<string, KeyCallers> {
  const keys = new Map<string, { firstSeen: Map<string, string>; called: Set<string>; aboveInfo: boolean }>();
  for (const row of rows) {
    const caller = callerOf(row);
    if (!caller) continue;
    const key = keys.get(row.aggKey) ?? {
      firstSeen: new Map<string, string>(),
      called: new Set<string>(),
      aboveInfo: false,
    };
    if (row.splitAddress?.role === "destination") key.called.add(caller);
    const time = row.timestamp || "~"; // a record with no time comes last
    const known = key.firstSeen.get(caller);
    if (known === undefined || time < known) key.firstSeen.set(caller, time);
    key.aboveInfo ||= SEVERITY_RANK[row.severity] < SEVERITY_RANK.Info;
    keys.set(row.aggKey, key);
  }
  return new Map(
    [...keys].map(([key, { firstSeen, called, aboveInfo }]) => [
      key,
      { callers: byFirstSeen(firstSeen), called, aboveInfo },
    ]),
  );
}

/** The most rows one key may keep, so that the split stays inside the budget. */
export function rowsPerKey(keys: Iterable<Pick<KeyCallers, "callers" | "aboveInfo">>): number {
  const counts = [...keys].filter((k) => k.aboveInfo).map((k) => k.callers.length);
  const made = (limit: number): number => counts.reduce((sum, n) => sum + (n <= limit ? n : 1), 0);
  let limit = CALLER_ROWS_MAX;
  while (limit > 1 && made(limit) > CALLER_ROWS_BUDGET) limit -= 1;
  return limit;
}

/** `12 different addresses (203.0.113.1, …, +7 more)`. */
export function addressCount(addresses: readonly string[]): string {
  const more = addresses.length - ADDRESSES_SHOWN;
  const shown = [...addresses.slice(0, ADDRESSES_SHOWN), ...(more > 0 ? [`+${more} more`] : [])];
  return `${addresses.length} different addresses (${shown.join(", ")})`;
}

function countedCallers({ callers, called }: KeyCallers): CountedCallers {
  const roleOf = (address: string): Role => (called.has(address) ? "destination" : "source");
  return {
    text: addressCount(callers),
    labels: callers.slice(0, LABEL_ADDRESSES_MAX).map((address) => ({ address, role: roleOf(address) })),
  };
}

/** The row's text with the counted addresses in place of its own address and that address's name. */
function countedText(description: string, caller: string, kind: AddressKind, count: string): string {
  const text = `${COUNT_LEAD[kind]}${count}`;
  if (kind === "table") {
    const [, before, own] = TABLE_ADDRESS_RE.exec(description) ?? [];
    if (own && cleanIp(own) === caller)
      return boundedTextTo(
        `${before}from ${count}${description.slice(before.length + own.length)}`,
        DESCRIPTION_MAX,
      );
    return boundedTextTo(description, DESCRIPTION_MAX - text.length) + text;
  }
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

/** The envelope with every address as a label, and without the one network source and its provenance. */
function countedEnvelope(canonical: CanonicalEventEnvelope, labels: LabelAddress[]): CanonicalEventEnvelope {
  const { network, ...rest } = canonical;
  const { source: _oneCaller, ...others } = network ?? {};
  const kept = Object.entries(canonical.fieldProvenance).filter(
    ([path]) => !path.startsWith("network.source."),
  );
  const fieldProvenance = {
    ...Object.fromEntries(kept),
    // The mapper names the field of a caller's label; a connection had no label until now.
    ...(canonical.labelAddresses
      ? {}
      : {
          labelAddresses: {
            origin: "raw" as const,
            confidence: "high" as const,
            rawFields: ["SOCKADDR.saddr"],
            recordLocators: canonical.evidence.rawRecords.map((record) => record.locator),
          },
        }),
  };
  return {
    ...rest,
    ...(Object.keys(others).length ? { network: others } : {}),
    labelAddresses: labels,
    fieldProvenance,
  };
}

/** The rows of one budget, keyed or counted; a row of the other one, or without an address, unchanged. */
function splitRows(rows: readonly AuditRow[], suffix: string, isOwn: (row: AuditRow) => boolean): AuditRow[] {
  const keys = callersByKey(rows.filter(isOwn));
  const limit = rowsPerKey(keys.values());
  const counted = new Map(
    [...keys]
      .filter(([, { callers }]) => callers.length > limit)
      .map(([key, group]) => [key, countedCallers(group)]),
  );
  const labelled = new Set<string>();
  return rows.map((row) => {
    if (!row.splitAddress || !isOwn(row)) return row;
    const { address, kind } = row.splitAddress;
    const group = counted.get(row.aggKey);
    if (!group) return { ...row, aggKey: `${row.aggKey}|${address}` };
    const { srcIp: _oneAddress, port: _itsPort, labelAddresses: _own, ...rest } = row;
    // A table row has no envelope, and the aggregation joins the lists of all members: one member has it.
    const isFirst = !labelled.has(row.aggKey);
    labelled.add(row.aggKey);
    return {
      ...rest,
      aggKey: `${row.aggKey}|${suffix}`,
      description: countedText(row.description, address, kind, group.text),
      ...(row.canonical ? { canonical: countedEnvelope(row.canonical, group.labels) } : {}),
      ...(!row.canonical && isFirst ? { labelAddresses: group.labels } : {}),
    };
  });
}

const isConnection = (row: AuditRow): boolean => row.splitAddress?.kind === "connection";
const isCaller = (row: AuditRow): boolean => hasSplitAddress(row) && !isConnection(row);

/**
 * The mapped audit rows, in their order, keyed by address, or counted where one action has too many
 * addresses. A counted row's text and addresses go on EVERY member, since a more severe member
 * replaces the text the row shows. A row without such an address is returned as it is.
 *
 * `batch` is for a reader that cannot hold a whole import: each batch counts for itself, so a later one
 * gets its own counted row instead of joining a row whose text says an older number.
 */
export function splitByCallerAddress(rows: readonly AuditRow[], batch = 0): AuditRow[] {
  const callersSplit = splitRows(rows, `addresses|${batch}`, isCaller);
  return splitRows(callersSplit, `connections|${batch}`, isConnection);
}
