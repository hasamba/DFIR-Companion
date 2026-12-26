// SSH and PAM sign-in lines of a text log, kept apart by the caller (#4204) and the account (#4223), and
// lines about local accounts, such as a new account or a `sudo` command, by the account (#4239), and by
// the command of `sudo` when it has a number (#4251). The
// syslog and journald keys ignore the numbers of a message, so guesses from sixty addresses, an intruder's
// good sign-ins as `ops1` and `ops2`, or two new accounts, became one row that named one of them.
//
// The rule is the one Linux audit rows follow (auditCallerRows.ts): a row for each one up to a limit for
// one action and a budget for the import, and above either one row that says how many there were. The
// accounts get only the budget that the callers leave, so no caller loses its row to them. The split
// only adds to the mapper's key: rows that key keeps apart never join here.
//
// These importers stream, so the rows with a caller or an account are held until the end, or up to
// `heldRowsMax` of them. The decision is made ONCE: a caller or an account that got its own row keeps it,
// and every later one goes to the counted row, whose numbers are written when the import is finished.
// Refused sign-ins, good ones, lines about local accounts and numbered `sudo` commands are held and
// decided apart, so that a guessing attack or a busy cron job does not use the budget of the others. A
// command stands where a sign-in has its caller, but it does not lower the limit of the accounts.

import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import {
  addressCount,
  byFirstSeen,
  CALLER_ROWS_BUDGET,
  CALLER_ROWS_MAX,
  rowsPerKey,
} from "./auditCallerRows.js";
import { LABEL_ADDRESSES_MAX } from "./canonicalLabelAddresses.js";
import { neutraliseForgedNotes } from "./derivedNote.js";
import type { EventAggregator } from "./eventAggregate.js";
import type { NameInText, NameWord } from "./localAccountNames.js";
import { oneLine, type MappedEvent, type SiemEvent } from "./siemImport.js";
import { callerAddress, type CallerForm, type SignInKind, type SignInNames } from "./signInNames.js";
import { SEVERITY_RANK } from "./stateTypes.js";

/** Rows with a caller or an account that a streaming importer holds before the decision. */
export const HELD_SIGN_INS_MAX = 50_000;

/** A mapped row with the names that keep it apart. Only this module reads them; they are not stored. */
export interface SignInRow extends MappedEvent {
  signIn?: Omit<SignInNames, "keyText">;
}

/** The fields a row of this line has: what keeps it apart, and the address an attacker label raises. */
export function callerFields(names: SignInNames | null): Pick<SignInRow, "signIn" | "labelAddresses"> {
  if (!names) return {};
  const { keyText: _inTheKey, ...signIn } = names;
  const { address } = signIn;
  return { signIn, ...(address ? { labelAddresses: [{ address, role: "source" }] } : {}) };
}

/**
 * A sign-in row with the parts of its final key. `account` and `caller` are "" when the line has none.
 * The caller of a `sudo` line with a numbered command is that command.
 */
interface HeldRow {
  row: MappedEvent;
  signIn: Omit<SignInNames, "keyText">;
  ordinal: number;
  base: string;
  account: string;
  caller: string;
}

function heldRow(row: MappedEvent, signIn: HeldRow["signIn"], ordinal: number): HeldRow {
  const { address, hostName, account, actor, command } = signIn;
  const kind = address ? "" : hostName ? "|host" : "|no caller";
  return {
    row,
    signIn,
    ordinal,
    base: `${row.aggKey}${actor ? `|by:${boundedAggKey(actor.toLowerCase())}` : ""}${kind}`,
    account: boundedAggKey(account?.text.toLowerCase() ?? ""),
    // A command is compared with its case: `ls -a` and `ls -A` differ.
    caller: command ? boundedAggKey(oneLine(command.text)) : address || (hostName?.text.toLowerCase() ?? ""),
  };
}

/** The key with its account. The word before the name keeps it from looking like another part. */
const accountKey = (base: string, account: string): string => `${base}${account && `|acct:${account}`}`;
const countedAccountsKey = (base: string): string => `${base}|accounts`;
const callerKey = (key: string, caller: string): string => `${key}${caller && `|from:${caller}`}`;

/** The accounts of one base key with the callers of each. */
interface BaseGroup {
  accounts: Map<string, Set<string>>;
  aboveInfo: boolean;
}

const callersOfAll = ({ accounts }: BaseGroup): Set<string> =>
  new Set([...accounts.values()].flatMap((callers) => [...callers]));

/**
 * The most accounts one key may keep a row for. It goes down while the rows, with every caller that the
 * full limit allows, are over the budget. At 1 the split is the one by caller alone.
 *
 * A line about local accounts has no caller, so a key with one account makes one row at any limit. It is
 * not counted: a server where one account runs hundreds of commands would else join all other accounts.
 * Commands are not counted here either; they have a limit of their own.
 */
function accountsPerKey(groups: Iterable<BaseGroup>, kind: SignInKind): number {
  const rowsOf = (callers: number): number =>
    kind !== "command" && callers <= CALLER_ROWS_MAX ? callers : 1;
  const hasCaller = kind === "refused" || kind === "accepted";
  const sizes = [...groups]
    .filter((group) => group.aboveInfo && (hasCaller || group.accounts.size > 1))
    .map((group) => ({
      accounts: group.accounts.size,
      apart: [...group.accounts.values()].reduce((sum, callers) => sum + rowsOf(callers.size), 0),
      joined: rowsOf(callersOfAll(group).size),
    }));
  const made = (limit: number): number =>
    sizes.reduce((sum, { accounts, apart, joined }) => sum + (accounts <= limit ? apart : joined), 0);
  let limit = CALLER_ROWS_MAX;
  while (limit > 1 && made(limit) > CALLER_ROWS_BUDGET) limit -= 1;
  return limit;
}

/** The accounts and the callers that get a row of their own, as finished keys. */
interface Decision {
  ownAccounts: ReadonlySet<string>;
  ownCallers: ReadonlySet<string>;
}

function decideRows(rows: readonly HeldRow[], kind: SignInKind): Decision {
  const bases = new Map<string, BaseGroup>();
  for (const { row, base, account, caller } of rows) {
    const group = bases.get(base) ?? { accounts: new Map<string, Set<string>>(), aboveInfo: false };
    group.accounts.set(account, (group.accounts.get(account) ?? new Set<string>()).add(caller));
    group.aboveInfo ||= SEVERITY_RANK[row.severity] < SEVERITY_RANK.Info;
    bases.set(base, group);
  }
  const accountLimit = accountsPerKey(bases.values(), kind);
  const ownAccounts = new Set<string>();
  const groups: { key: string; callers: string[]; aboveInfo: boolean }[] = [];
  const later: { key: string; callers: string[] }[] = []; // the row for accounts that are still to come
  for (const [base, group] of bases) {
    const joined = { key: countedAccountsKey(base), callers: [...callersOfAll(group)] };
    if (group.accounts.size > accountLimit) {
      groups.push({ ...joined, aboveInfo: group.aboveInfo });
      continue;
    }
    later.push(joined);
    for (const [account, callers] of group.accounts) {
      const key = accountKey(base, account);
      ownAccounts.add(key);
      groups.push({ key, callers: [...callers], aboveInfo: group.aboveInfo });
    }
  }
  // A command form with one command makes one row at any limit, so hundreds of them lower none.
  const callerLimit = rowsPerKey(kind === "command" ? groups.filter((g) => g.callers.length > 1) : groups);
  const ownCallers = new Set<string>();
  for (const { key, callers } of [...groups, ...later])
    if (callers.length <= callerLimit) for (const caller of callers) ownCallers.add(callerKey(key, caller));
  return { ownAccounts, ownCallers };
}

/** What a counted row counts, each with its first time; the key of a name is how names are compared. */
interface CountedNames {
  form: CallerForm;
  addresses: Map<string, string>;
  hostNames: Map<string, string>; // or the commands of `sudo`, which stand in the same place
  hostWord: string;
  accounts: Map<string, string>;
  accountWord: NameWord;
  spelling: Map<string, string>; // of an account, as its first line writes it
}

function noteFirst(firstSeen: Map<string, string>, name: string, time: string): boolean {
  const first = firstSeen.get(name);
  if (first !== undefined && first <= time) return false;
  firstSeen.set(name, time);
  return true;
}

const DESCRIPTION_MAX = 600; // the mappers' own
const HEAD_MIN = 64;
const SINGLE_NAME_MAX = 200;
// One private-use character stands for a counted name until the import is finished.
const ACCOUNTS_MARK = "\uE000";
const HOST_NAMES_MARK = "\uE001";
const SHOWN_ADDRESS_RE = /(?<![\w.:])(from |rhost=)?([0-9a-f:.]*[0-9a-f])( port \d+)?/gi;

/** The row's text with a mark in place of each counted name; a name that the length limit cut out has none. */
function markedText(description: string, names: readonly { name: NameInText; mark: string }[]): string {
  return names
    .map(({ name, mark }) => ({ mark, ...placeOf(description, name) }))
    .sort((a, b) => b.start - a.start) // from the right: a mark must not move the places before it
    .reduce(
      (text, { mark, start, end }) => (end > start ? text.slice(0, start) + mark + text.slice(end) : text),
      description,
    );
}

/** Where the text shows the name, up to the end of a text that was cut inside it; empty when nowhere. */
function placeOf(description: string, name: NameInText): { start: number; end: number } {
  // The account of a `sudo` line is the message's first word, after `syslog sudo: ` or `journald [sudo]: `.
  const lead = oneLine(name.before) || ": ";
  const found = description.indexOf(lead);
  if (found < 0) return { start: 0, end: 0 };
  const after = found + lead.length;
  const start = after + description.slice(after).search(/\S|$/);
  const shown = oneLine(name.text);
  const rest = description.slice(start);
  if (rest.startsWith(shown)) return { start, end: start + shown.length };
  return { start, end: shown.startsWith(rest) ? description.length : start };
}

/** `head`, `value` and `tail` inside the limit; the value is never cut. */
function fittedText(head: string, value: string, tail: string, max: number): string {
  const shownTail = boundedTextTo(tail, max - HEAD_MIN - value.length);
  return boundedTextTo(head, Math.max(HEAD_MIN, max - value.length - shownTail.length)) + value + shownTail;
}

/** The text with the counted addresses in place of the one address, and its port, that it shows. */
function countedAddresses(
  description: string,
  form: CallerForm,
  addresses: readonly string[],
  max: number,
): string {
  const known = new Set(addresses);
  const shown = [...description.matchAll(SHOWN_ADDRESS_RE)].filter(
    ([, lead, address, port]) =>
      (form === "rhost" ? lead?.toLowerCase() === "rhost=" : !!lead || !!port) &&
      known.has(callerAddress(address)),
  );
  const own = shown.at(form === "last" ? -1 : 0);
  const count = addressCount(addresses);
  // A very long account name pushes the address out of the text; the count then goes at the end.
  if (!own) return atEnd(description, `from ${count}`, max);
  const tail = description.slice(own.index + own[0].length);
  return fittedText(description.slice(0, own.index), `${own[1] ?? "from "}${count}`, tail, max);
}

const atEnd = (text: string, value: string, max: number): string =>
  `${boundedTextTo(text, max - value.length - 3)} — ${value}`;

/** The text with the value in place of the mark, or at its end when the mark was cut out. */
function withValue(text: string, mark: string, value: string, max: number): string {
  if (!value) return text;
  const at = text.indexOf(mark);
  return at < 0 ? atEnd(text, value, max) : fittedText(text.slice(0, at), value, text.slice(at + 1), max);
}

/** The number of names and the first of them, or the one name. */
function countedNames(names: readonly string[], word: string): string {
  const text = names.length > 1 ? addressCount(names, word) : boundedTextTo(names[0] ?? "", SINGLE_NAME_MAX);
  return neutraliseForgedNotes(text); // the aggregator has cleaned the row's text, but not these names
}

function finishedRow(event: SiemEvent, group: CountedNames | undefined): SiemEvent {
  if (!group) return event;
  const addresses = byFirstSeen(group.addresses);
  const accounts = byFirstSeen(group.accounts).map((name) => group.spelling.get(name) ?? name);
  const accountText = countedNames(accounts, group.accountWord);
  const hostText = countedNames(byFirstSeen(group.hostNames), group.hostWord);
  const callerMax = DESCRIPTION_MAX - (accountText ? accountText.length + 3 : 0);
  const withHosts = withValue(event.description, HOST_NAMES_MARK, hostText, callerMax);
  const withCallers =
    addresses.length > 1 ? countedAddresses(withHosts, group.form, addresses, callerMax) : withHosts;
  return {
    ...event,
    description: withValue(withCallers, ACCOUNTS_MARK, accountText, DESCRIPTION_MAX),
    ...(addresses.length
      ? {
          labelAddresses: addresses
            .slice(0, LABEL_ADDRESSES_MAX)
            .map((address) => ({ address, role: "source" as const })),
        }
      : {}),
  };
}

/** One budget: holds its rows, decides once, and keeps the names of its counted rows. */
function createCallerSplit(target: EventAggregator, heldRowsMax: number, kind: SignInKind) {
  let held: HeldRow[] | null = [];
  let decision: Decision = { ownAccounts: new Set(), ownCallers: new Set() };
  const counted = new Map<string, CountedNames>();

  const send = ({ row, signIn, ordinal, base, account, caller }: HeldRow): void => {
    const ownKey = accountKey(base, account);
    const countsAccount = !!account && !decision.ownAccounts.has(ownKey);
    const withAccount = countsAccount ? countedAccountsKey(base) : ownKey;
    const countsCaller = !!caller && !decision.ownCallers.has(callerKey(withAccount, caller));
    const aggKey = countsCaller ? `${withAccount}|callers` : callerKey(withAccount, caller);
    if (!countsAccount && !countsCaller) return target.add({ ...row, aggKey }, ordinal);

    const names = counted.get(aggKey) ?? {
      form: signIn.form,
      addresses: new Map(),
      hostNames: new Map(),
      hostWord: signIn.command ? "commands" : "host names",
      accounts: new Map(),
      accountWord: signIn.accountWord ?? "accounts",
      spelling: new Map(),
    };
    counted.set(aggKey, names);
    const time = row.timestamp || "~"; // a line with no time comes last
    const marks: { name: NameInText; mark: string }[] = [];
    if (countsAccount && signIn.account) {
      if (noteFirst(names.accounts, account, time)) names.spelling.set(account, oneLine(signIn.account.text));
      marks.push({ name: signIn.account, mark: ACCOUNTS_MARK });
    }
    const named = signIn.command ?? signIn.hostName; // the caller as a name in the text, not an address
    if (countsCaller) noteFirst(named ? names.hostNames : names.addresses, caller, time);
    if (countsCaller && named) marks.push({ name: named, mark: HOST_NAMES_MARK });
    const description = marks.length ? markedText(row.description, marks) : row.description;
    const { labelAddresses, ...rest } = row; // joining the list on each line of a flood is slow
    target.add({ ...rest, description, aggKey, ...(countsCaller ? {} : { labelAddresses }) }, ordinal);
  };

  const decide = (): void => {
    if (!held) return;
    const rows = held;
    held = null;
    decision = decideRows(rows, kind);
    for (const row of rows) send(row);
  };

  return {
    counted,
    decide,
    add(row: HeldRow): void {
      if (!held) return send(row);
      held.push(row);
      if (held.length >= heldRowsMax) decide();
    },
  };
}

/**
 * The aggregator with its sign-in rows kept apart by caller and account. A row that names neither goes
 * straight on. Without `heldRowsMax` every such row is held, for an importer that has them all in memory.
 */
export function withCallerRows(
  target: EventAggregator,
  opts: { aggregate?: boolean; heldRowsMax?: number } = {},
): EventAggregator {
  if (opts.aggregate === false) return target;
  const heldRowsMax = opts.heldRowsMax ?? Infinity;
  const splits = {
    refused: createCallerSplit(target, heldRowsMax, "refused"),
    accepted: createCallerSplit(target, heldRowsMax, "accepted"),
    local: createCallerSplit(target, heldRowsMax, "local"),
    command: createCallerSplit(target, heldRowsMax, "command"),
  };
  let arrivals = 0;
  return {
    add(row: SignInRow, ordinal: number = arrivals): void {
      arrivals++;
      if (!row.signIn) return target.add(row, ordinal);
      splits[row.signIn.kind].add(heldRow(row, row.signIn, ordinal));
    },
    finish() {
      const inOrder = [splits.refused, splits.accepted, splits.local, splits.command];
      for (const split of inOrder) split.decide();
      const { events, groups } = target.finish();
      const groupOf = (key: string) => inOrder.find((split) => split.counted.has(key))?.counted.get(key);
      return { groups, events: events.map((e) => finishedRow(e, groupOf(e.aggKey ?? ""))) };
    },
  };
}
