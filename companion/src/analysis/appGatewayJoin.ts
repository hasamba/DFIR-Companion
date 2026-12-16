// The access ↔ WAF join of one App Gateway upload (#3692): per transaction, what the WAF said about
// the request. Learned over the WHOLE upload before any row is mapped (the streaming import's
// preliminary pass, or the whole-file parser's first pass), so record order and batch borders do not
// matter — a combined export (the legacy AzureDiagnostics table holds both categories) joins
// wherever its WAF rows sit.
//
// The key is the gateway's resource id + the transaction id: one transaction id names one request on
// one gateway, never across gateways. Only transactions an ATTACK-family rule matched, or that the
// WAF blocked or allowed outright, are kept — protocol and bot noise says nothing a request row
// needs. The map is bounded (TXN_MAX); a transaction past it is counted and does not join, and the
// import note says how many. This is join CONTEXT only: no count here becomes a row.
// Two separate uploads (an access export and a WAF export) are not joined (see the manual).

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

export interface AgwVerdict {
  /** Attack-family labels the WAF matched on this transaction, sorted. */
  families: string[];
  blocked: boolean;
  allowed: boolean;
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

export function createAgwJoinLearner(bound = TXN_MAX): AgwJoinLearner {
  const verdicts = new Map<string, { families: Set<string>; blocked: boolean; allowed: boolean }>();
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
      for (const [k, v] of verdicts)
        out.set(k, { families: [...v.families].sort(), blocked: v.blocked, allowed: v.allowed });
      return { verdicts: out, overflow: overflowKeys.size, bound };
    },
  };
}

/** The verdict in a few words, for the row's tag and its aggregation key. "" when there is none. */
export function verdictWords(v: AgwVerdict | undefined): string {
  if (!v) return "";
  const state = v.blocked ? "blocked" : v.allowed ? "allowed by a custom rule" : "matched, not blocked";
  return v.families.length ? `${state}: ${v.families.join(", ")}` : state;
}
