// The access ↔ WAF join of App Gateway records (#3692): per transaction, what the WAF said about the
// request. Learned over the WHOLE upload before any row is mapped (the streaming import's
// preliminary pass, or the whole-file parser's first pass), so record order and batch borders do not
// matter — a combined export (the legacy AzureDiagnostics table holds both categories) joins
// wherever its WAF rows sit.
//
// The key is the gateway's resource id + the transaction id: one transaction id names one request on
// one gateway, never across gateways. Only transactions an ATTACK-family rule matched, or that the
// WAF blocked or allowed outright, are kept — protocol and bot noise says nothing a request row
// needs. The map is bounded (TXN_MAX); a transaction past it is counted and does not join, and the
// import note says how many. This is join CONTEXT only: no count here becomes a row.
//
// Across uploads (#3718), both orders:
//   - access file second: the learner is SEEDED with the verdicts the WAF rows already in the forensic
//     timeline carry (ingest/agwJoinSeed.ts). The upload's own records are learned first, the seed
//     fills the rest of the bound, and a key's facts are merged as one upload would merge them. A
//     verdict the seed changed is marked `seeded`, with the upload's own facts beside it (`own`), so
//     the row's description says only what its own file says (the Sigma re-grade pairs on it);
//   - WAF file second: the merge chain raises the stored access rows (agwJoinMerge.ts).
// Both read importer-stamped envelope blocks (canonicalAgwJoin.ts), never description text.

import {
  agwFields,
  agwGateway,
  agwKindOf,
  field,
  wafAction,
  wafFamily,
  type AgwFields,
} from "./appGatewayRecord.js";

type Row = Record<string, unknown>;

export const TXN_MAX = 250_000;
const FAMILIES_MAX = 8;

export interface AgwFacts {
  /** Attack-family labels the WAF matched on this transaction, sorted. */
  families: string[];
  blocked: boolean;
  allowed: boolean;
}

export interface AgwVerdict extends AgwFacts {
  /** The seed (WAF rows of a separate upload) added to what this upload's own records say (#3718). */
  seeded?: true;
  /** With `seeded`: what this upload's own records say, when they say anything. */
  own?: AgwFacts;
}

export interface AgwJoin {
  verdicts: ReadonlyMap<string, AgwVerdict>;
  /** Transactions that did not fit the map. */
  overflow: number;
  /** The map's bound (TXN_MAX unless a test lowers it). */
  bound: number;
}

/** "" when the record names no gateway or no transaction: an unscoped transaction id joins nothing. */
export const agwJoinKey = (f: AgwFields): string => {
  const txn = field(f, "transactionid").toLowerCase();
  const gateway = agwGateway(f);
  return txn && gateway ? `${gateway}|${txn}` : "";
};

export interface AgwJoinLearner {
  add(raw: readonly Row[]): void;
  finish(): AgwJoin;
}

type Acc = { families: Set<string>; blocked: boolean; allowed: boolean };
const factsOf = (v: Acc): AgwFacts => ({
  families: [...v.families].sort(),
  blocked: v.blocked,
  allowed: v.allowed,
});
const sameFacts = (a: AgwFacts, b: AgwFacts): boolean =>
  a.blocked === b.blocked && a.allowed === b.allowed && a.families.join("|") === b.families.join("|");

/** `own` with the seed's facts for the same key merged in, as one upload's learner merges records. */
function withSeed(own: AgwFacts | undefined, seed: AgwFacts): AgwVerdict {
  const merged: AgwFacts = {
    families: [...new Set([...(own?.families ?? []), ...seed.families])].sort().slice(0, FAMILIES_MAX),
    blocked: (own?.blocked ?? false) || seed.blocked,
    allowed: (own?.allowed ?? false) || seed.allowed,
  };
  if (own && sameFacts(own, merged)) return own;
  return { ...merged, seeded: true, ...(own ? { own } : {}) };
}

/**
 * The upload's learner. `seed` (#3718): verdicts of WAF rows the case already holds, merged in at
 * finish — after the upload's own records, so the seed never crowds them out of the bound.
 */
export function createAgwJoinLearner(bound = TXN_MAX, seed?: ReadonlyMap<string, AgwFacts>): AgwJoinLearner {
  const verdicts = new Map<string, Acc>();
  const overflowKeys = new Set<string>(); // bounded too: past `bound` more, the count is a floor
  return {
    add(raw) {
      for (const rec of raw) {
        const f = agwFields(rec);
        if (agwKindOf(f) !== "waf") continue;
        const key = agwJoinKey(f);
        if (!key) continue;
        const family = wafFamily(field(f, "rulesettype"), field(f, "ruleid"));
        const action = wafAction(field(f, "action"));
        const attack = family.cls === "attack";
        if (!attack && action !== "blocked" && action !== "allowed") continue;
        let v = verdicts.get(key);
        if (!v) {
          if (verdicts.size >= bound) {
            if (overflowKeys.size < bound) overflowKeys.add(key);
            continue;
          }
          v = { families: new Set(), blocked: false, allowed: false };
          verdicts.set(key, v);
        }
        if (attack && v.families.size < FAMILIES_MAX) v.families.add(family.label);
        if (action === "blocked") v.blocked = true;
        if (action === "allowed") v.allowed = true;
      }
    },
    finish() {
      const out = new Map<string, AgwVerdict>();
      for (const [k, v] of verdicts) out.set(k, factsOf(v));
      for (const [k, s] of seed ?? []) {
        const own = out.get(k);
        if (!own && out.size >= bound) {
          if (overflowKeys.size < bound) overflowKeys.add(k);
          continue;
        }
        out.set(k, withSeed(own, s));
      }
      return { verdicts: out, overflow: overflowKeys.size, bound };
    },
  };
}

/** The verdict in a few words, for the row's tag and its aggregation key. "" when there is none. */
export function verdictWords(v: AgwFacts | undefined): string {
  if (!v) return "";
  const state = v.blocked ? "blocked" : v.allowed ? "allowed by a custom rule" : "matched, not blocked";
  return v.families.length ? `${state}: ${v.families.join(", ")}` : state;
}
