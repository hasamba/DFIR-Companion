import type { ForensicEvent } from "./stateTypes.js";
import { canonicalHostName, resolveHost, type HostAliasIndex } from "./hostAlias.js";
import { classifyHit } from "./remediationShapes.js";
import {
  ACCOUNT_STATES,
  HOST_STATES,
  accountKey,
  type AccountState,
  type ContainmentChange,
  type ContainmentProof,
  type ContainmentState,
  type HostState,
  type SubjectKind,
} from "./containmentStore.js";

// Containment summary (#3230): the analyst's current state per host and per account, the counts every
// surface shows, and the RECURRENCE flag. Pure — no I/O.
//
// The state is the analyst's and only the analyst's: the last change recorded for a subject wins, and
// nothing here moves it. Recurrence is a FACT placed beside a `verified-clean` state — "N High/Critical
// forensic-timeline rows on this subject are dated after it was marked verified clean" — never a
// verdict and never a state change. It reuses the remediation-boundary building blocks: the host alias
// fold, the account principal comparison and the evidence-class table (remediationShapes.ts), and it
// reads the forensic timeline only (CLAUDE.md §7), High and Critical only.
//
// Denominators: every count is "of N tracked" — subjects an analyst has recorded a state for. A host
// with High activity nobody tracked is reported separately as `untracked`, never folded in.

export const HISTORY_PER_SUBJECT_MAX = 20;
export const RECURRENCE_IDS_MAX = 20;
export const UNTRACKED_NAMES_MAX = 200;
/** A row whose time is this close to when the case received it may carry an import-time fallback. */
const IMPORT_FALLBACK_MS = 1000;
const HIGH_PLUS = new Set(["High", "Critical"]);

export interface ContainmentRecurrence {
  /** When the subject was (last) marked verified clean. */
  since: string;
  /** High/Critical rows dated after `since` that name the subject. Raises the flag when above 0. */
  events: number;
  firstAt?: string;
  lastAt?: string;
  eventIds: string[];
  /** Evidence class per counted row (remediationShapes.ts): a detection's time is not the object's. */
  byClass: Record<string, number>;
  /** Counted rows whose time may be the import time rather than the artifact's own. */
  timeUncertain: number;
  /** Accounts only: rows naming the user with the domain recorded on one side only. Listed, not counted. */
  possible: number;
}

export interface ContainmentRow {
  kind: SubjectKind;
  name: string;
  state: ContainmentState;
  since: string;
  by: string;
  note: string;
  proof?: ContainmentProof;
  changeCount: number;
  history: ContainmentChange[];
  recurrence?: ContainmentRecurrence;
}

export interface ContainmentCounts {
  tracked: { hosts: number; accounts: number };
  hosts: Record<HostState, number>;
  accounts: Record<AccountState, number>;
  /** Subjects marked verified clean that carry a recurrence flag. Absent when the timeline was not read. */
  recurrences?: number;
  /** Hosts / accounts on High+ forensic rows with no containment record. Absent when the timeline was not read. */
  untracked?: { hosts: number; accounts: number };
}

export interface ContainmentSummary {
  hosts: ContainmentRow[];
  accounts: ContainmentRow[];
  counts: ContainmentCounts;
  /** Suggestions for the record form: subjects on High+ rows with no state yet (capped). */
  untracked?: { hosts: string[]; accounts: string[] };
  /** Set on the redacted export's copy: counts only, every row withheld. */
  redacted?: true;
}

export interface ContainmentInput {
  changes: readonly ContainmentChange[];
  /** The forensic timeline, false positives removed. Absent: counts and states only, no recurrence. */
  events?: readonly ForensicEvent[];
  aliasIndex?: HostAliasIndex;
  /** Clock-skew aligned epoch (clockSkew.ts alignedEpochOf) when alignment is on. */
  alignedAt?: (e: ForensicEvent) => number | undefined;
}

/** The key a host subject is tracked under: canonical spelling, folded through analyst merges / fleet links. */
export function hostSubjectKey(name: string, index?: HostAliasIndex): string {
  return index ? resolveHost(index, name) : canonicalHostName(name);
}

export function subjectKey(kind: SubjectKind, name: string, index?: HostAliasIndex): string {
  return kind === "host" ? hostSubjectKey(name, index) : accountKey(name);
}

/** The subject's current state, or null when nobody has recorded one. Changes are in append order. */
export function currentState(
  changes: readonly ContainmentChange[],
  kind: SubjectKind,
  name: string,
  index?: HostAliasIndex,
): ContainmentState | null {
  const key = subjectKey(kind, name, index);
  let state: ContainmentState | null = null;
  for (const c of changes) if (c.kind === kind && subjectKey(kind, c.name, index) === key) state = c.to;
  return state;
}

function zeroCounts<T extends string>(states: readonly T[]): Record<T, number> {
  return Object.fromEntries(states.map((s) => [s, 0])) as Record<T, number>;
}

function rowsOf(
  changes: readonly ContainmentChange[],
  kind: SubjectKind,
  index?: HostAliasIndex,
): ContainmentRow[] {
  const grouped = new Map<string, ContainmentChange[]>();
  for (const c of changes) {
    if (c.kind !== kind) continue;
    const key = subjectKey(kind, c.name, index);
    grouped.set(key, [...(grouped.get(key) ?? []), c]);
  }
  return [...grouped.values()]
    .map((list) => {
      const last = list[list.length - 1];
      return {
        kind,
        name: last.name,
        state: last.to,
        since: last.at,
        by: last.analyst,
        note: last.note,
        ...(last.proof ? { proof: last.proof } : {}),
        changeCount: list.length,
        history: list.slice(-HISTORY_PER_SUBJECT_MAX),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
}

// ───────────────────────────── accounts ─────────────────────────────

interface Principal {
  user: string;
  domain: string; // first DNS label, lower-case — CORP and corp.example.com are one domain
}

function principalOf(raw: string, extraDomain?: string): Principal {
  const s = raw.trim().toLowerCase();
  let user = s;
  let domain = "";
  const at = s.indexOf("@");
  const bs = s.indexOf("\\");
  if (at > 0) [user, domain] = [s.slice(0, at), s.slice(at + 1)];
  else if (bs > 0) [domain, user] = [s.slice(0, bs), s.slice(bs + 1)];
  if (!domain && extraDomain) domain = extraDomain.trim().toLowerCase();
  return { user, domain: domain.split(".")[0] ?? "" };
}

/** The principals a row names: its structured account (with its own domain field) and its actor. */
function principalsOf(e: ForensicEvent): Principal[] {
  const c = e.canonical;
  const out: Principal[] = [];
  if (c?.account?.name) out.push(principalOf(c.account.name, c.account.domain));
  if (c?.actor?.kind === "account" && c.actor.name) out.push(principalOf(c.actor.name));
  return out;
}

type AccountMatch = "match" | "possible" | null;

function matchPrincipal(want: Principal, have: readonly Principal[]): AccountMatch {
  let possible = false;
  for (const p of have) {
    if (!p.user || p.user !== want.user) continue;
    if (p.domain && want.domain) {
      if (p.domain === want.domain) return "match";
      continue; // another domain is another principal
    }
    if (!p.domain && !want.domain) return "match";
    possible = true; // the domain is recorded on one side only
  }
  return possible ? "possible" : null;
}

// ───────────────────────────── recurrence ─────────────────────────────

/**
 * The row's LATEST time: an aggregated row spans `timestamp` (first occurrence) to `endTimestamp`
 * (last), and a run that began before the mark but repeated after it is activity after the mark.
 * The clock-alignment offset of the first occurrence applies to the last one too.
 */
function eventEpoch(e: ForensicEvent, alignedAt?: ContainmentInput["alignedAt"]): number | undefined {
  const raw = Date.parse(e.timestamp);
  const aligned = alignedAt?.(e);
  const first = aligned ?? (Number.isFinite(raw) ? raw : undefined);
  if (first === undefined) return undefined;
  const end = e.endTimestamp ? Date.parse(e.endTimestamp) : NaN;
  if (!Number.isFinite(end) || !Number.isFinite(raw)) return first;
  return Math.max(first, end + (first - raw));
}

function timeUncertain(e: ForensicEvent): boolean {
  if (!e.importedAt) return false;
  const a = Date.parse(e.timestamp);
  const b = Date.parse(e.importedAt);
  return Number.isFinite(a) && Number.isFinite(b) && Math.abs(a - b) < IMPORT_FALLBACK_MS;
}

interface Tally {
  rec: ContainmentRecurrence;
  firstMs: number;
  lastMs: number;
}

function newTally(since: string): Tally {
  return {
    rec: { since, events: 0, eventIds: [], byClass: {}, timeUncertain: 0, possible: 0 },
    firstMs: Infinity,
    lastMs: -Infinity,
  };
}

function count(t: Tally, e: ForensicEvent, at: number, sinceMs: number): void {
  const cls = classifyHit(e, sinceMs).cls;
  if (cls === "listing-of-older-object") return; // the object predates the mark; not new activity
  t.rec.events += 1;
  t.rec.byClass[cls] = (t.rec.byClass[cls] ?? 0) + 1;
  if (timeUncertain(e)) t.rec.timeUncertain += 1;
  if (t.rec.eventIds.length < RECURRENCE_IDS_MAX) t.rec.eventIds.push(e.id);
  if (at < t.firstMs) [t.firstMs, t.rec.firstAt] = [at, new Date(at).toISOString()];
  if (at > t.lastMs) [t.lastMs, t.rec.lastAt] = [at, new Date(at).toISOString()];
}

/** One pass over the High+ rows: hosts by alias-folded key, accounts against each clean principal. */
function applyRecurrence(
  hosts: ContainmentRow[],
  accounts: ContainmentRow[],
  events: readonly ForensicEvent[],
  input: ContainmentInput,
): void {
  const cleanHosts = new Map<string, { row: ContainmentRow; sinceMs: number; tally: Tally }>();
  for (const row of hosts) {
    if (row.state !== "verified-clean") continue;
    cleanHosts.set(hostSubjectKey(row.name, input.aliasIndex), {
      row,
      sinceMs: Date.parse(row.since),
      tally: newTally(row.since),
    });
  }
  const cleanAccounts = accounts
    .filter((row) => row.state === "verified-clean")
    .map((row) => ({
      row,
      want: principalOf(row.name),
      sinceMs: Date.parse(row.since),
      tally: newTally(row.since),
    }));
  if (!cleanHosts.size && !cleanAccounts.length) return;

  for (const e of events) {
    if (!HIGH_PLUS.has(e.severity)) continue;
    const at = eventEpoch(e, input.alignedAt);
    if (at === undefined) continue;
    const host = e.asset ? cleanHosts.get(hostSubjectKey(e.asset, input.aliasIndex)) : undefined;
    if (host && at > host.sinceMs) count(host.tally, e, at, host.sinceMs);
    if (!cleanAccounts.length) continue;
    const principals = principalsOf(e);
    if (!principals.length) continue;
    for (const acct of cleanAccounts) {
      if (at <= acct.sinceMs) continue;
      const m = matchPrincipal(acct.want, principals);
      if (m === "match") count(acct.tally, e, at, acct.sinceMs);
      else if (m === "possible") acct.tally.rec.possible += 1;
    }
  }
  for (const { row, tally } of [...cleanHosts.values(), ...cleanAccounts]) {
    if (tally.rec.events > 0 || tally.rec.possible > 0) row.recurrence = tally.rec;
  }
}

function untrackedOf(
  events: readonly ForensicEvent[],
  hosts: readonly ContainmentRow[],
  accounts: readonly ContainmentRow[],
  index?: HostAliasIndex,
): { hosts: string[]; accounts: string[] } {
  const trackedHosts = new Set(hosts.map((r) => hostSubjectKey(r.name, index)));
  const trackedAccounts = new Set(accounts.map((r) => accountKey(r.name)));
  const h = new Map<string, string>();
  const a = new Map<string, string>();
  for (const e of events) {
    if (!HIGH_PLUS.has(e.severity)) continue;
    if (e.asset) {
      const key = hostSubjectKey(e.asset, index);
      if (key && !trackedHosts.has(key) && !h.has(key)) h.set(key, key);
    }
    const acct = e.canonical?.account?.name?.trim();
    if (acct && !trackedAccounts.has(accountKey(acct)) && !a.has(accountKey(acct)))
      a.set(accountKey(acct), acct);
  }
  const sorted = (m: Map<string, string>) => [...m.values()].sort((x, y) => x.localeCompare(y));
  return { hosts: sorted(h), accounts: sorted(a) };
}

export function buildContainmentSummary(input: ContainmentInput): ContainmentSummary {
  const hosts = rowsOf(input.changes, "host", input.aliasIndex);
  const accounts = rowsOf(input.changes, "account", input.aliasIndex);
  const hostCounts = zeroCounts(HOST_STATES);
  const accountCounts = zeroCounts(ACCOUNT_STATES);
  for (const r of hosts) hostCounts[r.state as HostState] += 1;
  for (const r of accounts) accountCounts[r.state as AccountState] += 1;
  const counts: ContainmentCounts = {
    tracked: { hosts: hosts.length, accounts: accounts.length },
    hosts: hostCounts,
    accounts: accountCounts,
  };
  if (!input.events) return { hosts, accounts, counts };

  applyRecurrence(hosts, accounts, input.events, input);
  const untracked = untrackedOf(input.events, hosts, accounts, input.aliasIndex);
  return {
    hosts,
    accounts,
    counts: {
      ...counts,
      recurrences: [...hosts, ...accounts].filter((r) => (r.recurrence?.events ?? 0) > 0).length,
      untracked: { hosts: untracked.hosts.length, accounts: untracked.accounts.length },
    },
    untracked: {
      hosts: untracked.hosts.slice(0, UNTRACKED_NAMES_MAX),
      accounts: untracked.accounts.slice(0, UNTRACKED_NAMES_MAX),
    },
  };
}

/** Plain-English label for a state, shared by the report and the handoff text. */
export const STATE_LABEL: Readonly<Record<ContainmentState, string>> = {
  "not-contained": "not contained",
  "network-isolated": "network isolated",
  "persistence-removed": "persistence removed",
  reimaged: "reimaged",
  "verified-clean": "verified clean",
  "at-risk": "at risk",
  disabled: "disabled",
  "password-reset": "password reset",
  "sessions-revoked": "sessions/tokens revoked",
  "mfa-reset": "MFA reset",
};

/** "2 of 5 tracked hosts network isolated, 1 reimaged …" — only the states that hold a subject. */
export function countsSentence(counts: ContainmentCounts, kind: SubjectKind): string {
  const tracked = kind === "host" ? counts.tracked.hosts : counts.tracked.accounts;
  const noun = kind === "host" ? "host" : "account";
  if (!tracked) return `No ${noun} containment state recorded.`;
  const per = (kind === "host" ? counts.hosts : counts.accounts) as Record<string, number>;
  const parts = Object.entries(per)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n} ${STATE_LABEL[s as ContainmentState]}`);
  return `${tracked} tracked ${noun}${tracked === 1 ? "" : "s"}: ${parts.join(", ")}.`;
}

/** The Handoff Brief's plain containment input (#3230), or undefined when nothing is tracked. */
export function handoffContainmentOf(summary: ContainmentSummary):
  | {
      tracked: { hosts: number; accounts: number };
      hosts: Record<string, number>;
      accounts: Record<string, number>;
      rows: { kind: string; name: string; state: string; by: string; since: string; proof?: string }[];
    }
  | undefined {
  const { counts } = summary;
  if (!counts.tracked.hosts && !counts.tracked.accounts) return undefined;
  const rows = [...summary.hosts, ...summary.accounts].map((r) => ({
    kind: r.kind,
    name: r.name,
    state: r.state,
    by: r.by,
    since: r.since,
    ...(r.proof ? { proof: `${r.proof.kind} ${r.proof.ref}` } : {}),
  }));
  return { tracked: counts.tracked, hosts: counts.hosts, accounts: counts.accounts, rows };
}
