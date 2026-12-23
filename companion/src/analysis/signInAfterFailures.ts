// A successful sign-in after failures or an MFA block on the same account, from another address or
// client (#4010, T1078.004): the moment an account is taken over. The success itself is graded Info
// by m365Import.ts's mapSignIn and so never reaches the forensic timeline (CLAUDE.md §7); this reads
// the sign-in observation store (#2301), like mfaFatigue.ts (the model for this file), and renders a
// High row that goes through the ordinary import → merge → tagger → demote path. Pure.
//
// The rule, per account in one tenant, oldest first:
//   - evidence is at least SIGNIN_FAILURE_THRESHOLD credential failures, or one MFA block, in the
//     SIGNIN_LOOKBACK_HOURS before the success, from a different address or client than it;
//   - only an interactive success fires; a success clears only the failures it explains (same address
//     and client — a mistyped password — or the same sign-in flow), and an address already reported
//     does not fire again for the same failures;
//   - an address and client the account signed in from successfully shortly before the failures is
//     the account's own, so someone else's failures do not make its next sign-in an alert.

import { createHash } from "node:crypto";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { normalizeTime, type MappedEvent } from "./siemImport.js";
import { isMfaBlock } from "./signInObservation.js";
import type { StoredAuthObservation } from "./authObservationStore.js";

export const SIGNIN_FAILURE_THRESHOLD = 3;
export const SIGNIN_LOOKBACK_HOURS = 24;
export const SIGNIN_AFTER_FAILURES_MAX = 256;
const REFS_MAX = 50;
const IPS_SHOWN_MAX = 5;
const SAME_RECORD_MS = 5_000; // an Entra record and its UAL copy

type Obs = StoredAuthObservation;

export interface SignInAfterFailuresEpisode {
  identity: string;
  success: Obs;
  failures: number;
  blocks: number;
  blockCodes: string[];
  start: string;
  end: string;
  ips: string[];
  refs: Obs[];
}

const isSuccess = (o: Obs): boolean => o.resultCode === "0" || (!o.resultCode && o.outcome === "success");
const isEvidence = (o: Obs): boolean => isMfaBlock(o) || o.outcome === "failed";
/** A success, a credential failure or an MFA block: all the detector reads. */
export const isSignInAfterFailuresInput = (o: Obs): boolean => isSuccess(o) || isEvidence(o);

const ms = (o: Obs): number => Date.parse(o.timestamp);
const norm = (s: string): string => s.trim().toLowerCase();
const differ = (a?: string, b?: string): boolean => !!a && !!b && a !== b;

/** A different address or a different client; an unnamed one is never counted as different. */
const elsewhere = (f: Obs, s: Obs): boolean =>
  differ(f.sourceIp, s.sourceIp) || differ(f.userAgent, s.userAgent);

/** A step of the success's own authentication flow (an MFA interrupt, then its completion). */
const sameFlow = (f: Obs, s: Obs): boolean => !!f.correlationId && f.correlationId === s.correlationId;

const copyOf = (a: Obs, b: Obs): boolean =>
  a.importer !== b.importer && a.sourceIp === b.sourceIp && Math.abs(ms(a) - ms(b)) <= SAME_RECORD_MS;

function compare(a: Obs, b: Obs): number {
  return (
    ms(a) - ms(b) ||
    Number(isSuccess(a)) - Number(isSuccess(b)) ||
    a.importBatch.localeCompare(b.importBatch) ||
    a.locator.localeCompare(b.locator)
  );
}

/** The row identity of an alert on this success: tenant, account, address and hour. */
export const signInAfterFailuresIdentity = (s: Obs): string =>
  createHash("sha256")
    .update(`${norm(s.hostOrTenant)}|${norm(s.account)}|${s.sourceIp}|${s.timestamp.slice(0, 13)}`)
    .digest("hex")
    .slice(0, 16);

function episodeOf(evidence: Obs[], s: Obs): SignInAfterFailuresEpisode {
  const identity = signInAfterFailuresIdentity(s);
  const blocks = evidence.filter(isMfaBlock);
  return {
    identity,
    success: s,
    failures: evidence.length - blocks.length,
    blocks: blocks.length,
    blockCodes: [...new Set(blocks.map((b) => b.resultCode!))].sort(),
    start: new Date(ms(evidence[0])).toISOString(),
    end: new Date(ms(evidence[evidence.length - 1])).toISOString(),
    ips: [...new Set(evidence.map((o) => o.sourceIp).filter(Boolean))].sort(),
    refs: [...evidence.slice(-(REFS_MAX - 1)), s],
  };
}

/** A success from the same address and client, or one finishing the same flow, explains that failure. */
const explains = (s: Obs, f: Obs): boolean => sameFlow(f, s) || !elsewhere(f, s);

/**
 * Whether the account already used this success's address and client: shortly before the failures, or
 * in a success already reported for them.
 */
const known = (
  earlier: readonly Obs[],
  reported: readonly Obs[],
  s: Obs,
  firstFailure: number,
): SignInVerdict | undefined => {
  const own = earlier.find(
    (p) =>
      !differ(p.userAgent, s.userAgent) &&
      ms(p) <= firstFailure &&
      firstFailure - ms(p) <= SIGNIN_LOOKBACK_HOURS * 3_600_000,
  );
  if (own) return { why: "own-address", at: own.timestamp };
  const told = reported.find((p) => !differ(p.userAgent, s.userAgent) && ms(p) >= firstFailure);
  return told ? { why: "reported", at: told.timestamp } : undefined;
};

/** Why a success does not raise the alert (#4048): the detector's own decision, for the row's note. */
export type SignInVerdict =
  { why: "own-address"; at: string } | { why: "reported"; at: string } | { why: "too-few"; counting: number }; // and no MFA block: one alone would be enough

// A failure's Entra record and its UAL copy. `pending` is oldest first, so only its tail can match.
function isCopy(pending: readonly Obs[], o: Obs): boolean {
  for (let i = pending.length - 1; i >= 0 && ms(o) - ms(pending[i]) <= SAME_RECORD_MS; i--)
    if (copyOf(pending[i], o)) return true;
  return false;
}

const at = (index: Map<string, Obs[]>, o: Obs): Obs[] =>
  index.get(o.sourceIp) ?? index.set(o.sourceIp, []).get(o.sourceIp)!;

function accountEpisodes(
  group: readonly Obs[],
  onQuiet?: (success: Obs, verdict: SignInVerdict) => void,
): SignInAfterFailuresEpisode[] {
  const windowMs = SIGNIN_LOOKBACK_HOURS * 3_600_000;
  const episodes: SignInAfterFailuresEpisode[] = [];
  const successes = new Map<string, Obs[]>(); // by address
  const reported = new Map<string, Obs[]>(); // by address
  let pending: Obs[] = []; // unexplained failures and MFA blocks, oldest first
  for (const o of group) {
    if (!isSuccess(o)) {
      if (isEvidence(o) && !isCopy(pending, o)) pending.push(o);
      continue;
    }
    // A non-interactive token request proves no new sign-in: it neither fires nor explains anything.
    if (o.interactive !== false) {
      pending = pending.filter((f) => ms(o) - ms(f) <= windowMs);
      const evidence = pending.filter((f) => !explains(o, f));
      const enough =
        evidence.some(isMfaBlock) ||
        evidence.filter((f) => !isMfaBlock(f)).length >= SIGNIN_FAILURE_THRESHOLD;
      // `interactive === true`: a row stored before the field existed cannot say what it was.
      if (o.interactive && o.sourceIp) {
        const quiet: SignInVerdict | undefined = enough
          ? known(at(successes, o), at(reported, o), o, ms(evidence[0]))
          : { why: "too-few", counting: evidence.filter((f) => !isMfaBlock(f)).length };
        if (quiet) onQuiet?.(o, quiet);
        else {
          episodes.push(episodeOf(evidence, o));
          at(reported, o).push(o);
        }
      }
      // The rest stays: the account owner signing in does not answer someone else's guessing.
      pending = pending.filter((f) => !explains(o, f));
    }
    at(successes, o).push(o);
  }
  return episodes;
}

/** Every episode in the observations, earliest success first. Pure, order-independent. */
export function signInAfterFailuresEpisodes(
  observations: readonly Obs[],
  onQuiet?: (success: Obs, verdict: SignInVerdict) => void,
): SignInAfterFailuresEpisode[] {
  const groups = new Map<string, Obs[]>();
  for (const o of observations) {
    if (!o.hostOrTenant || !norm(o.account) || !Number.isFinite(ms(o))) continue;
    if (!isSignInAfterFailuresInput(o)) continue;
    const k = `${norm(o.hostOrTenant)}\n${norm(o.account)}`;
    (groups.get(k) ?? groups.set(k, []).get(k)!).push(o);
  }
  return [...groups.values()]
    .flatMap((g) => accountEpisodes(g.sort(compare), onQuiet))
    .sort((a, b) => ms(a.success) - ms(b.success) || a.identity.localeCompare(b.identity));
}

const plain = (s: string): string => s.replace(/\[/g, "(").replace(/\]/g, ")");
const count = (n: number, noun: string): string => `${n} ${noun}${n === 1 ? "" : "s"}`;

function describe(e: SignInAfterFailuresEpisode, truncatedHistory: boolean): string {
  const s = e.success;
  const why = [
    e.failures ? count(e.failures, "failed sign-in") : "",
    e.blocks ? `${count(e.blocks, "MFA block")} (${e.blockCodes.join(", ")})` : "",
  ]
    .filter(Boolean)
    .join(" and ");
  const more = e.ips.length > IPS_SHOWN_MAX ? ` (+${e.ips.length - IPS_SHOWN_MAX} more)` : "";
  const from = e.ips.length ? ` from ${e.ips.slice(0, IPS_SHOWN_MAX).join(", ")}${more}` : "";
  const history = truncatedHistory ? "; sign-ins after the query cap were not read" : "";
  return boundedTextTo(
    `Sign-in after failures: ${plain(s.account)} signed in successfully from ${s.sourceIp} at ${s.timestamp}` +
      ` after ${why}${from} between ${e.start} and ${e.end}` +
      `${s.app ? ` — via ${plain(s.app)}` : ""}${s.userAgent ? ` [ua: ${s.userAgent}]` : ""}${history}`,
    600,
  );
}

const ROW = { importer: "m365", parserVersion: "1", mappingVersion: "m365-signin-after-failures-v1" };
const TYPE = "signin-after-failures-pattern";
export const SIGNIN_AFTER_FAILURES_AGG_PREFIX = "signin-after-failures|";

function episodeRow(e: SignInAfterFailuresEpisode, truncatedHistory: boolean): MappedEvent {
  const s = e.success;
  return {
    timestamp: normalizeTime(s.timestamp),
    description: describe(e, truncatedHistory),
    severity: "High",
    mitre: e.failures ? ["T1078.004", "T1110"] : ["T1078.004"],
    aggKey: boundedAggKey(`${SIGNIN_AFTER_FAILURES_AGG_PREFIX}${e.identity}`),
    sources: ["Microsoft 365"],
    canonical: createCanonicalEvent({
      event: { category: "authentication", type: TYPE, outcome: "pattern" },
      actor: { kind: "account", name: s.account },
      account: { name: s.account },
      target: { kind: "host", name: s.hostOrTenant },
      network: { source: { address: s.sourceIp, provenance: "edge-observed" } },
      time: { observed: s.timestamp, normalized: normalizeTime(s.timestamp) },
      evidence: {
        rawRecords: e.refs.map((o) => ({
          source: o.importer,
          locator: `${o.importBatch}:${o.locator}`,
          ...(o.recordId ? { recordId: o.recordId } : {}),
        })),
      },
      producer: { ...ROW, ruleVersions: ["signin-after-failures-v1"] },
    }),
  };
}

/** The rows of these episodes, bounded, with one disclosed overflow row. */
export function signInAfterFailuresPatternRows(
  episodes: readonly SignInAfterFailuresEpisode[],
  opts: { truncatedHistory: boolean },
): MappedEvent[] {
  const rows = episodes.slice(0, SIGNIN_AFTER_FAILURES_MAX).map((e) => episodeRow(e, opts.truncatedHistory));
  const omitted = episodes.length - SIGNIN_AFTER_FAILURES_MAX;
  if (omitted <= 0) return rows;
  return [
    ...rows,
    {
      timestamp: "",
      description: `Sign-in after failures: ${count(omitted, "further episode")} beyond the ${SIGNIN_AFTER_FAILURES_MAX} reported — not shown`,
      severity: "Medium",
      mitre: ["T1078.004"],
      aggKey: boundedAggKey(`${SIGNIN_AFTER_FAILURES_AGG_PREFIX}omitted|${omitted}`),
      sources: ["Microsoft 365"],
      canonical: createCanonicalEvent({
        event: { category: "authentication", type: TYPE, action: "omitted" },
        time: { observed: "", normalized: "" },
        evidence: { rawRecords: [{ source: "m365", locator: "omitted" }] },
        producer: ROW,
      }),
    },
  ];
}
