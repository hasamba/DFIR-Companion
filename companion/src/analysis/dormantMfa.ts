// A long-unused account that registers a new MFA method (T1098.005): an attacker who holds the
// password of an account nobody uses enrols their own phone. An ordinary registration stays Info.
//
// Read from the person sign-in record (personSignInRow.ts), never from a timeline. What it requires:
//   - no successful sign-in for DORMANT_DAYS. The silence may end up to RETURN_DAYS before the
//     registration: whoever registers has just signed in, so that sign-in is the return, not use;
//   - logs that cover those DORMANT_DAYS: in each SLICE_DAYS of them, two OTHER people of the same
//     domain signed in. A hole, a short log or an export of one person proves nothing, and the
//     import note says how many registrations could not be checked;
//   - an account with no earlier sign-in at all is reported as weaker evidence, and not when the
//     record shows it was created in that time.
//
// The row's id is the account and the day, so a rebuild from more evidence restates the one row. Pure.

import { createHash } from "node:crypto";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import type { PersonSignIn, PersonSignInProvider } from "./personSignInRow.js";
import { normalizeTime, type MappedEvent } from "./siemImport.js";

export const DORMANT_DAYS = 30;
export const RETURN_DAYS = 7;
export const DORMANT_MFA_ROWS_MAX = 256;
const SLICE_DAYS = 6;
const OTHERS_MIN = 2;
const DAY_MS = 86_400_000;
const DORMANT_MS = DORMANT_DAYS * DAY_MS;
const RETURN_MS = RETURN_DAYS * DAY_MS;
const IMPORTER = "m365";
const AGG_PREFIX = `dormant-mfa|${IMPORTER}|`;

/** Sources whose rows show that the Microsoft sign-in log covers a day. */
const MICROSOFT: ReadonlySet<PersonSignInProvider> = new Set(["entra", "m365-ual", "mde"]);

interface SignInPoint {
  ms: number;
  ip: string;
}

interface Silence {
  from: SignInPoint;
  to: SignInPoint;
}

/** One account's sign-ins, reduced to what a registration is judged by. */
interface History {
  first?: SignInPoint;
  last?: SignInPoint;
  silences: Silence[];
}

export interface DormantEpisode {
  identity: string;
  registration: PersonSignIn;
  /** The last successful sign-in before the silence; absent when the record holds none. */
  last?: SignInPoint;
  /** The sign-in that ended the silence, before the registration. */
  back?: SignInPoint;
}

export type DormantVerdict = { state: "supported" } | { state: "unsupported"; reason: string };

export interface DormantReport {
  episodes: DormantEpisode[];
  /** Registrations the sign-in logs do not reach back far enough to judge. */
  unchecked: PersonSignIn[];
  /** By row identity; a registration that could not be checked has none. */
  verdicts: Map<string, DormantVerdict>;
}

// The directory names a guest `frank_example.org#EXT#@tenant`; the guest's sign-ins carry the home
// address. One key for both, so a guest in use is not read as unused.
const GUEST = /^(.+)_([^_]+)#ext#@/;
export const dormantAccountKey = (account: string): string => {
  const name = account.trim().toLowerCase();
  const guest = GUEST.exec(name);
  return guest ? `${guest[1]}@${guest[2]}` : name;
};
const keyOf = dormantAccountKey;
const domainOf = (key: string): string => key.split("@")[1] ?? "";
const dayOf = (ms: number): number => Math.floor(ms / DAY_MS);

export const identityOf = (r: PersonSignIn): string =>
  createHash("sha256")
    .update(`${keyOf(r.account)}|${r.timestamp.slice(0, 10)}`)
    .digest("hex")
    .slice(0, 16);

/** The stable forensic-timeline id of such a row (from its aggKey), or undefined for any other row. */
export function dormantMfaEventId(e: { aggKey?: string }): string | undefined {
  if (!e.aggKey?.startsWith(AGG_PREFIX)) return undefined;
  const identity = e.aggKey.slice(AGG_PREFIX.length);
  return /^[0-9a-f]{16}$/.test(identity) ? `dormant-mfa-${identity}` : undefined;
}

type Judged =
  { is: "dormant"; last?: SignInPoint; back?: SignInPoint } | { is: "in-use" | "new-account" | "unchecked" };

/** A directory record that Microsoft's own service wrote: it names neither the person nor the address. */
const byService = (r: PersonSignIn): boolean => !r.ip && !r.by?.includes("@");

/** Judges every registration against the sign-ins, which are added oldest first. */
export class DormantMfaBuilder {
  private readonly registrations: PersonSignIn[];
  private readonly created = new Map<string, number[]>();
  private readonly people = new Map<string, History>();
  // domain -> day -> a few of the accounts that signed in. One more than needed, as the account
  // that is judged may be among them.
  private readonly days = new Map<string, Map<number, Set<string>>>();

  constructor(marks: readonly PersonSignIn[]) {
    this.registrations = marks
      .filter((m) => m.mark === "mfa-registered")
      .sort(
        (a, b) =>
          a.timestamp.slice(0, 10).localeCompare(b.timestamp.slice(0, 10)) ||
          Number(byService(a)) - Number(byService(b)) ||
          Date.parse(a.timestamp) - Date.parse(b.timestamp),
      );
    for (const r of this.registrations) this.people.set(keyOf(r.account), { silences: [] });
    for (const m of marks) {
      if (m.mark !== "account-created") continue;
      const key = keyOf(m.account);
      this.created.set(key, [...(this.created.get(key) ?? []), Date.parse(m.timestamp)]);
    }
  }

  add(page: readonly PersonSignIn[]): void {
    for (const row of page) {
      if (row.mark) continue;
      const key = keyOf(row.account);
      const ms = Date.parse(row.timestamp);
      if (MICROSOFT.has(row.provider)) this.cover(key, ms);
      const person = this.people.get(key);
      if (!person) continue;
      const point = { ms, ip: row.ip };
      if (person.last && ms - person.last.ms >= DORMANT_MS)
        person.silences.push({ from: person.last, to: point });
      person.first ??= point;
      person.last = point;
    }
  }

  finish(): DormantReport {
    const episodes: DormantEpisode[] = [];
    const verdicts = new Map<string, DormantVerdict>();
    const reported = new Map<string, DormantEpisode>();
    const unchecked: PersonSignIn[] = [];
    for (const r of this.registrations) {
      const judged = this.judge(r);
      if (judged.is === "unchecked") unchecked.push(r);
      const identity = identityOf(r);
      if (verdicts.get(identity)?.state === "supported") continue; // the same day's row already stands
      if (judged.is !== "dormant") {
        const reason = REASONS[judged.is];
        if (reason) verdicts.set(identity, { state: "unsupported", reason });
        continue;
      }
      const silence = `${keyOf(r.account)}|${judged.last?.ms ?? "none"}`;
      const earlier = reported.get(silence);
      if (earlier) {
        const reason = `an earlier registration at ${earlier.registration.timestamp} already reports this`;
        verdicts.set(identity, { state: "unsupported", reason });
        continue;
      }
      const episode = { identity, registration: r, last: judged.last, back: judged.back };
      reported.set(silence, episode);
      episodes.push(episode);
      verdicts.set(identity, { state: "supported" });
    }
    // An account-day that any of its records judged is not "unchecked".
    return { episodes, unchecked: unchecked.filter((r) => !verdicts.has(identityOf(r))), verdicts };
  }

  private cover(key: string, ms: number): void {
    const domain = domainOf(key);
    let days = this.days.get(domain);
    if (!days) this.days.set(domain, (days = new Map()));
    const day = dayOf(ms);
    const seen = days.get(day);
    if (!seen) days.set(day, new Set([key]));
    else if (seen.size <= OTHERS_MIN) seen.add(key);
  }

  /** Whether other people's sign-ins show that the logs cover the DORMANT_DAYS before `end`. */
  private covered(key: string, end: number): boolean {
    const days = this.days.get(domainOf(key));
    if (!days) return false;
    for (let start = dayOf(end) - DORMANT_DAYS; start < dayOf(end); start += SLICE_DAYS) {
      const others = new Set<string>();
      for (let day = start; day < start + SLICE_DAYS; day++)
        for (const account of days.get(day) ?? []) if (account !== key) others.add(account);
      if (others.size < OTHERS_MIN) return false;
    }
    return true;
  }

  private judge(r: PersonSignIn): Judged {
    const key = keyOf(r.account);
    const at = Date.parse(r.timestamp);
    const { first, last, silences } = this.people.get(key) ?? { silences: [] };
    const returned = (p?: SignInPoint) => (p && p.ms <= at ? p : undefined);
    if (!first || first.ms > at - RETURN_MS) {
      const back = returned(first);
      const end = back?.ms ?? at;
      if (this.created.get(key)?.some((c) => c > end - DORMANT_MS && c <= at)) return { is: "new-account" };
      return this.covered(key, end) ? { is: "dormant", back } : { is: "unchecked" };
    }
    const silence =
      silences.find((s) => s.from.ms <= at - RETURN_MS && s.to.ms > at - RETURN_MS) ??
      (last && last.ms <= at - RETURN_MS ? { from: last, to: undefined } : undefined);
    const back = returned(silence?.to);
    const end = back?.ms ?? at;
    if (!silence || end - silence.from.ms < DORMANT_MS) return { is: "in-use" };
    return this.covered(key, end) ? { is: "dormant", last: silence.from, back } : { is: "unchecked" };
  }
}

const REASONS: Partial<Record<Judged["is"], string>> = {
  "in-use": `the sign-ins now in the case show that the account was not unused for ${DORMANT_DAYS} days`,
  "new-account": "the account was created shortly before",
};

const plain = (s: string): string => s.replace(/\[/g, "(").replace(/\]/g, ")");
const from = (ip: string): string => (ip ? ` from ${ip}` : "");
const pointText = (p: SignInPoint): string => `${new Date(p.ms).toISOString()}${from(p.ip)}`;

function describe(e: DormantEpisode): string {
  const r = e.registration;
  const end = e.back?.ms ?? Date.parse(r.timestamp);
  const quiet = e.last
    ? `after ${Math.floor((end - e.last.ms) / DAY_MS)} days without a successful sign-in in the imported logs` +
      ` (last: ${pointText(e.last)})`
    : `with no earlier successful sign-in in the imported logs, which cover the ${DORMANT_DAYS} days before` +
      ` — weaker evidence: it may be a new account`;
  return boundedTextTo(
    `MFA method registered on a long-unused account: ${plain(r.account)} registered a new MFA method ${quiet}` +
      `; registered at ${r.timestamp}${r.by ? ` by ${plain(r.by)}` : ""}${from(r.ip)}` +
      (e.back ? `; signed in ${e.last ? "again " : ""}at ${pointText(e.back)}` : ""),
    600,
  );
}

function rowOf(e: DormantEpisode): MappedEvent {
  const r = e.registration;
  const time = normalizeTime(r.timestamp);
  return {
    timestamp: time,
    description: describe(e),
    severity: "Medium",
    mitre: ["T1098.005", "T1078.004"],
    aggKey: boundedAggKey(`${AGG_PREFIX}${e.identity}`),
    sources: ["Microsoft 365"],
    canonical: createCanonicalEvent({
      event: { category: "authentication", type: "dormant-account-mfa-registration", outcome: "pattern" },
      actor: { kind: "account", name: r.by ?? r.account },
      account: { name: r.account },
      ...(r.ip ? { network: { source: { address: r.ip, provenance: "edge-observed" } } } : {}),
      time: { observed: r.timestamp, normalized: time },
      evidence: {
        rawRecords: [
          {
            source: IMPORTER,
            locator: `${r.provider}:${r.recordId ?? r.timestamp}`,
            ...(r.recordId ? { recordId: r.recordId } : {}),
          },
        ],
      },
      producer: {
        importer: IMPORTER,
        parserVersion: "1",
        mappingVersion: "m365-dormant-mfa-v1",
        ruleVersions: ["dormant-mfa-v1"],
      },
    }),
  };
}

export const dormantMfaRows = (episodes: readonly DormantEpisode[]): MappedEvent[] =>
  episodes.slice(0, DORMANT_MFA_ROWS_MAX).map(rowOf);
