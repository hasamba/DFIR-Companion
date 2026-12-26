// SSH and PAM sign-in lines of a text log, kept apart by the caller's address (#4204). The syslog and
// journald keys ignore the numbers of a message, so guesses from sixty addresses, or an intruder's good
// sign-in after the owner's, became one row that named one address.
//
// The rule is the one Linux audit rows follow (auditCallerRows.ts): a row for each address up to a limit
// for one action and a budget for the import, and above either one row that says how many there were.
//
// These importers stream, so the rows with a caller are held until the end, or up to `heldRowsMax` of
// them. The decision is made ONCE: an address that got its own row keeps it, and every later one goes to
// the counted row, whose number is written when the import is finished. Good sign-ins are held and
// decided apart, so that a guessing attack does not use their budget.

import { boundedTextTo } from "./aggKey.js";
import { addressCount, byFirstSeen, rowsPerKey } from "./auditCallerRows.js";
import { LABEL_ADDRESSES_MAX } from "./canonicalLabelAddresses.js";
import type { EventAggregator } from "./eventAggregate.js";
import { cleanIp, type MappedEvent, type SiemEvent } from "./siemImport.js";
import { SEVERITY_RANK } from "./stateTypes.js";

/** Rows with a caller that a streaming importer holds before the decision. */
export const HELD_SIGN_INS_MAX = 50_000;

/** How the line gives the address: `rhost=` of PAM, the last `<address> port <n>`, or the first one. */
type CallerForm = "rhost" | "last" | "first";

interface SignInCaller {
  address: string;
  accepted: boolean;
  form: CallerForm;
}

/** A mapped row with the caller that keeps it apart. Only this module reads it; it is not stored. */
export interface SignInRow extends MappedEvent {
  signIn?: SignInCaller;
}

const SIGN_IN_RE = /\b(?:failed|accepted|invalid user|authentication failures?|authentication attempts)\b/i;
const REPEATED_RE = /^message repeated \d+ times: \[ ?/i;
const PAM_RE = /^pam[ _]/i;
const RHOST_RE = /\brhost=(\S+)/i;
// The words after the address of a disconnect are the client's own.
const DISCONNECT_RE = /^(?:error: )?received disconnect from (\S+?)(?: port \d+:|: )/i;
const AT_END_RE = /\bfrom (\S+?)(?: \[preauth\])?\]?$/i; // older sshd, and its PAM error, give no port
const WITH_PORT_RE = /(?<!\S)(\S+) port \d+/g;
const PORT_AFTER_RE = / port \d+/y;

/** The address as it is compared and shown, or "" for text that is not a caller's address. */
const callerAddress = (raw: string): string => cleanIp(raw).toLowerCase();

function findCaller(app: string, body: string): { match: RegExpExecArray; form: CallerForm } | null {
  const isSshd = /^sshd\b/i.test(app);
  const found = (match: RegExpExecArray | null | undefined, form: CallerForm) =>
    match ? { match, form } : null;
  // An account name comes before the address of sshd's own lines, and after the one of a PAM line: the
  // caller chooses it, so it must not be read as the address.
  if (!isSshd || PAM_RE.test(body)) return found(RHOST_RE.exec(body), "rhost");
  if (/^(?:error: )?received disconnect /i.test(body)) return found(DISCONNECT_RE.exec(body), "first");
  return found(AT_END_RE.exec(body) ?? [...body.matchAll(WITH_PORT_RE)].at(-1), "last");
}

/**
 * The caller of a sign-in line, and the line with a fixed word in place of the address and its port, for
 * the key. Null for any other line, and for one without a usable address: such a row stays as it was.
 */
export function signInCaller(app: string, message: string): (SignInCaller & { keyText: string }) | null {
  if (!SIGN_IN_RE.test(message)) return null;
  const lead = REPEATED_RE.exec(message)?.[0].length ?? 0;
  const body = message.slice(lead);
  const caller = findCaller(app, body);
  const address = caller ? callerAddress(caller.match[1]) : "";
  if (!caller || !address) return null;
  const start = lead + caller.match.index + caller.match[0].indexOf(caller.match[1]);
  PORT_AFTER_RE.lastIndex = start + caller.match[1].length;
  const end = PORT_AFTER_RE.test(message) ? PORT_AFTER_RE.lastIndex : start + caller.match[1].length;
  return {
    address,
    accepted: /^accepted\b/i.test(body),
    form: caller.form,
    keyText: `${message.slice(0, start)}<address>${message.slice(end)}`,
  };
}

/** The fields a row of this caller has: what keeps it apart, and the address an attacker label raises. */
export function callerFields(
  caller: ReturnType<typeof signInCaller>,
): Pick<SignInRow, "signIn" | "labelAddresses"> {
  if (!caller) return {};
  const { address, accepted, form } = caller;
  return { signIn: { address, accepted, form }, labelAddresses: [{ address, role: "source" }] };
}

/** The callers of one key with the first time of each. */
interface KeyCallers {
  form: CallerForm;
  firstSeen: Map<string, string>;
  aboveInfo: boolean;
}

function noteCaller(
  keys: Map<string, KeyCallers>,
  key: string,
  row: MappedEvent,
  caller: SignInCaller,
): void {
  const known = keys.get(key) ?? { form: caller.form, firstSeen: new Map(), aboveInfo: false };
  const time = row.timestamp || "~"; // a line with no time comes last
  const first = known.firstSeen.get(caller.address);
  if (first === undefined || time < first) known.firstSeen.set(caller.address, time);
  known.aboveInfo ||= SEVERITY_RANK[row.severity] < SEVERITY_RANK.Info;
  keys.set(key, known);
}

const DESCRIPTION_MAX = 600; // the mappers' own
const HEAD_MIN = 64;
const SHOWN_ADDRESS_RE = /(?<![\w.:])(from |rhost=)?([0-9a-f:.]*[0-9a-f])( port \d+)?/gi;

/** The row's text with the counted addresses in place of the one address, and its port, that it shows. */
function countedText(description: string, form: CallerForm, addresses: readonly string[]): string {
  const known = new Set(addresses);
  const shown = [...description.matchAll(SHOWN_ADDRESS_RE)].filter(
    ([, lead, address, port]) =>
      (form === "rhost" ? lead?.toLowerCase() === "rhost=" : !!lead || !!port) &&
      known.has(callerAddress(address)),
  );
  const own = shown.at(form === "last" ? -1 : 0);
  const count = addressCount(addresses);
  // A very long account name pushes the address out of the text; the count then goes at the end.
  if (!own) {
    const text = ` — from ${count}`;
    return boundedTextTo(description, DESCRIPTION_MAX - text.length) + text;
  }
  const text = `${own[1] ?? "from "}${count}`;
  const tail = description.slice(own.index + own[0].length);
  const shownTail = boundedTextTo(tail, DESCRIPTION_MAX - HEAD_MIN - text.length);
  const headMax = Math.max(HEAD_MIN, DESCRIPTION_MAX - text.length - shownTail.length);
  return boundedTextTo(description.slice(0, own.index), headMax) + text + shownTail;
}

/** One budget: holds its rows, decides once, and keeps the callers of its counted rows. */
function createCallerSplit(target: EventAggregator, heldRowsMax: number) {
  let held: { row: MappedEvent; caller: SignInCaller; ordinal: number }[] | null = [];
  const ownRows = new Set<string>();
  const counted = new Map<string, KeyCallers>();

  const send = (row: MappedEvent, caller: SignInCaller, ordinal: number): void => {
    const own = `${row.aggKey}|${caller.address}`;
    if (ownRows.has(own)) return target.add({ ...row, aggKey: own }, ordinal);
    const aggKey = `${row.aggKey}|addresses`;
    noteCaller(counted, aggKey, row, caller);
    const { labelAddresses: _atTheEnd, ...rest } = row; // joining the list on each line of a flood is slow
    target.add({ ...rest, aggKey }, ordinal);
  };

  const decide = (): void => {
    if (!held) return;
    const rows = held;
    held = null;
    const keys = new Map<string, KeyCallers>();
    for (const { row, caller } of rows) noteCaller(keys, row.aggKey, row, caller);
    const groups = [...keys].map(([key, { firstSeen, aboveInfo }]) => ({
      key,
      callers: [...firstSeen.keys()],
      aboveInfo,
    }));
    const limit = rowsPerKey(groups);
    for (const { key, callers } of groups)
      if (callers.length <= limit) for (const address of callers) ownRows.add(`${key}|${address}`);
    for (const { row, caller, ordinal } of rows) send(row, caller, ordinal);
  };

  return {
    counted,
    decide,
    add(row: MappedEvent, caller: SignInCaller, ordinal: number): void {
      if (!held) return send(row, caller, ordinal);
      held.push({ row, caller, ordinal });
      if (held.length >= heldRowsMax) decide();
    },
  };
}

function finishedRow(event: SiemEvent, group: KeyCallers | undefined): SiemEvent {
  if (!group) return event;
  const addresses = byFirstSeen(group.firstSeen);
  return {
    ...event,
    ...(addresses.length > 1 ? { description: countedText(event.description, group.form, addresses) } : {}),
    labelAddresses: addresses.slice(0, LABEL_ADDRESSES_MAX).map((address) => ({ address, role: "source" })),
  };
}

/**
 * The aggregator with its sign-in rows kept apart by caller address. A row without a caller goes straight
 * on. Without `heldRowsMax` every row with a caller is held, for an importer that has them all in memory.
 */
export function withCallerRows(
  target: EventAggregator,
  opts: { aggregate?: boolean; heldRowsMax?: number } = {},
): EventAggregator {
  if (opts.aggregate === false) return target;
  const heldRowsMax = opts.heldRowsMax ?? Infinity;
  const refused = createCallerSplit(target, heldRowsMax);
  const accepted = createCallerSplit(target, heldRowsMax);
  let arrivals = 0;
  return {
    add(row: SignInRow, ordinal: number = arrivals): void {
      arrivals++;
      if (!row.signIn) return target.add(row, ordinal);
      (row.signIn.accepted ? accepted : refused).add(row, row.signIn, ordinal);
    },
    finish() {
      refused.decide();
      accepted.decide();
      const { events, groups } = target.finish();
      const groupOf = (key: string) => refused.counted.get(key) ?? accepted.counted.get(key);
      return { groups, events: events.map((e) => finishedRow(e, groupOf(e.aggKey ?? ""))) };
    },
  };
}
