// The App Gateway join blocks of FOLDED rows (#3718). The mapper stamps each row with its own
// transaction key (appGatewayAccess.ts `agwAccess`, appGatewayImport.ts `agwWaf`), but the aggregator
// keeps only the shown member's envelope (eventAggregate.ts applyEventIdentity), so a row that folded
// forty requests would list one. This collects, per output group, the keys of the members that
// actually reached it, and re-stamps the group's block once the groups are final:
//   - whole-file: every mapped row under its final aggregation key (after the record gate);
//   - streamed: the rows the output budget routed into a forensic group, under that group's key
//     (cloudStreamProviders.ts). A coarse or catch-all budget group mixes statuses and gateways: it
//     carries no block, and its requests are counted as not checked for a WAF verdict.
// A one-row group keeps the block its row was mapped with. Then a row whose verdict came from the
// seed (scope "case") is graded and noted through agwJoinMerge.ts applyAgwJoin — the same function
// the merge chain uses, so the chain's recount of it is byte-identical.

import type { MappedEvent, SiemEvent } from "./siemImport.js";
import type { AgwJoin } from "./appGatewayJoin.js";
import { agwKeySet, type AgwAccessBlock, type AgwKeySet, type AgwWafBlock } from "./canonicalAgwJoin.js";
import {
  agwFactsFor,
  applyAgwJoin,
  countAgw,
  type AgwFactsLookup,
  type AgwTxnFacts,
} from "./agwJoinMerge.js";

/** Output groups whose members are collected; a group past it carries no block when it folded rows. */
export const AGW_FOLD_GROUPS_MAX = 50_000;

interface Members {
  ids: AgwKeySet;
  total: number;
  dropped: boolean;
}

export interface AgwFold {
  /** A row that reached the output group `group`. */
  add(row: MappedEvent, group: string): void;
  /** The finished events with their blocks re-stamped and seeded verdicts graded. */
  stamp<T extends SiemEvent>(
    events: readonly T[],
    join: AgwJoin | undefined,
  ): { events: T[]; unchecked: number };
}

/** The ids a row lists: an access row's per gateway, a WAF row's on its one gateway. */
function rowIds(row: MappedEvent): { pairs: Array<[string, string]>; total: number } | null {
  const a = row.canonical?.agwAccess;
  if (a)
    return {
      pairs: Object.entries(a.keys).flatMap(([gw, ids]) => ids.map((t): [string, string] => [gw, t])),
      total: a.total,
    };
  const w = row.canonical?.agwWaf; // a mapped row: one gateway (others come only from correlation)
  return w ? { pairs: w.txns.map((t): [string, string] => [w.gateway, t.t]), total: w.total } : null;
}

/** A gateway's verdicts from the upload's join (seed included), as the merge chain reads the case's. */
export function joinLookup(join: AgwJoin | undefined): AgwFactsLookup {
  return (gateway) => ({
    get(txn: string): AgwTxnFacts | undefined {
      const v = join?.verdicts.get(`${gateway}|${txn}`);
      return v ? { f: v.families, b: v.blocked, a: v.allowed } : undefined;
    },
  });
}

function accessBlock(b: AgwAccessBlock, m: Members): AgwAccessBlock {
  return { ...b, keys: m.ids.keys(), total: m.total, overflow: m.dropped || m.total > m.ids.size };
}

function wafBlock(b: AgwWafBlock, m: Members, lookup: AgwFactsLookup): AgwWafBlock {
  const facts = lookup(b.gateway);
  const txns = (m.ids.keys()[b.gateway] ?? []).flatMap((t) => {
    const v = facts?.get(t);
    return v ? [{ t, f: [...v.f], b: v.b, a: v.a }] : [];
  });
  return { gateway: b.gateway, txns, total: m.total, overflow: m.dropped || m.total > m.ids.size };
}

export function createAgwFold(): AgwFold {
  const groups = new Map<string, Members>();
  return {
    add(row, group) {
      const listed = rowIds(row);
      if (!listed) return;
      let m = groups.get(group);
      if (!m) {
        if (groups.size >= AGW_FOLD_GROUPS_MAX) return;
        m = { ids: agwKeySet(), total: 0, dropped: false };
        groups.set(group, m);
      }
      m.total += listed.total;
      for (const [gw, t] of listed.pairs) if (!m.ids.add(gw, t)) m.dropped = true;
    },
    stamp(events, join) {
      const lookup = joinLookup(join);
      let unchecked = 0;
      const out = events.map((e) => {
        const c = e.canonical;
        if (!c || (!c.agwAccess && !c.agwWaf)) return e;
        const folded = (e.count ?? 1) > 1;
        const m = folded ? groups.get(e.aggKey ?? "") : undefined;
        if (folded && !m) {
          // A budget group that mixed requests: no block, and the requests were not checked.
          const { agwAccess, agwWaf: _w, ...rest } = c;
          if (agwAccess) unchecked += e.count ?? 1;
          return { ...e, canonical: rest };
        }
        if (c.agwWaf) return m ? { ...e, canonical: { ...c, agwWaf: wafBlock(c.agwWaf, m, lookup) } } : e;
        const listed = m ? accessBlock(c.agwAccess!, m) : c.agwAccess!;
        if (listed.scope !== "case") return m ? { ...e, canonical: { ...c, agwAccess: listed } } : e;
        // The verdicts it is graded with, from the raw records and the seed: kept on the row, so a
        // block whose WAF row the floor or the cap cuts still counts in a later recount (review F1).
        const facts = agwFactsFor(listed.keys, lookup);
        const block = facts ? { ...listed, facts } : listed;
        const row = { ...e, canonical: { ...c, agwAccess: block } };
        const counts = countAgw(block.keys, lookup, block.success);
        return counts.matched ? applyAgwJoin(row, block, counts) : row;
      });
      return { events: out, unchecked };
    },
  };
}
