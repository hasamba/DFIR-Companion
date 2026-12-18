// The envelope blocks of the App Gateway access ↔ WAF join across uploads (#3718). In one upload the
// importer joins a request to its WAF verdict itself (appGatewayJoin.ts). A Log Analytics export puts
// AGWAccessLogs and AGWFirewallLogs in separate files, so the facts the join needs are stamped on the
// rows by the importer, from the raw records, never read back from a description:
//   - `agwAccess` on every access web-request row: the transaction ids of the requests folded into
//     the row, per gateway (first seen first, at most AGW_TXNS_MAX in all), how many there were,
//     whether the row's status is 2xx, and — once a verdict from ANOTHER upload graded it — the counts
//     it was graded on and where the verdict came from (`scope`; absent = no verdict yet, "open");
//   - `agwWaf` on every WAF row: its gateway and, per transaction it lists, the verdict as the whole
//     WAF upload resolved it (attack families, blocked, allowed by a custom rule) — from the raw
//     records before the severity floor and the event cap, so a dropped Blocked row cannot turn a
//     block into a pass.
// An access row a seeded verdict graded also keeps that verdict per listed id (`facts`), and a WAF row
// correlation merged with another gateway's keeps both gateways (`others`) — Codex review F1, F2.
// Ids are grouped under their gateway: one folded access row can hold requests to several gateways
// (its fold key has no gateway), a transaction id names a request on ONE gateway, and a gateway id
// written once per row instead of once per id keeps a 256-request row near 9 KB, not 48 KB. A WAF
// row's fold key holds its gateway, so it has one.
// Kept beside canonicalEvent.ts so the envelope schema stays within its size bound.

import { z } from "zod";

/** Transaction ids kept per row; the requests past it are counted, not joined. */
export const AGW_TXNS_MAX = 256;
/** Gateways one access row may list (a fold key has no gateway, but one client rarely spans more). */
export const AGW_GATEWAYS_MAX = 16;
export const AGW_GATEWAY_LEN = 512;
export const AGW_TXN_LEN = 64;
const FAMILIES_MAX = 8;

/** Where an access row's verdict came from: its own upload, or WAF rows of a separate upload. */
export const AGW_JOIN_SCOPES = ["upload", "case"] as const;
export type AgwJoinScope = (typeof AGW_JOIN_SCOPES)[number];

/** gateway (lower-cased resource id) → transaction ids (lower-cased). */
export type AgwKeys = Record<string, string[]>;

const families = z.array(z.string().max(60)).max(FAMILIES_MAX);
const count = z.number().int().nonnegative();
const txnId = z.string().max(AGW_TXN_LEN);

/** How many transaction ids `keys` lists. */
export const agwKeyCount = (keys: AgwKeys): number =>
  Object.values(keys).reduce((n, ids) => n + ids.length, 0);

/** How many verdicts `facts` holds. */
export const agwFactCount = (facts: AgwFactsByGateway): number =>
  Object.values(facts).reduce((n, v) => n + v.length, 0);

const keysSchema = z
  .record(z.string().max(AGW_GATEWAY_LEN), z.array(txnId).max(AGW_TXNS_MAX))
  .refine((k) => Object.keys(k).length <= AGW_GATEWAYS_MAX && agwKeyCount(k) <= AGW_TXNS_MAX, {
    message: `at most ${AGW_GATEWAYS_MAX} gateways and ${AGW_TXNS_MAX} transaction ids`,
  });

/** One transaction's verdict as its WAF upload resolved it: families, blocked, allowed (custom rule). */
export const agwWafFactSchema = z.object({ t: txnId, f: families, b: z.boolean(), a: z.boolean() });

/** gateway → the resolved verdicts of listed ids (#3718 review F1). */
export type AgwFactsByGateway = Record<string, AgwWafFact[]>;

const factsSchema = z
  .record(z.string().max(AGW_GATEWAY_LEN), z.array(agwWafFactSchema).max(AGW_TXNS_MAX))
  .refine((k) => Object.keys(k).length <= AGW_GATEWAYS_MAX && agwFactCount(k) <= AGW_TXNS_MAX, {
    message: `at most ${AGW_GATEWAYS_MAX} gateways and ${AGW_TXNS_MAX} verdicts`,
  });

export const agwAccessBlockSchema = z.object({
  keys: keysSchema,
  /** Requests with a transaction id folded into the row; above the listed ids when `overflow`. */
  total: count,
  overflow: z.boolean(),
  /** The row's status is 2xx (the status is part of the fold key, so one value per row). */
  success: z.boolean(),
  matched: count.optional(),
  blocked: count.optional(),
  allowed: count.optional(),
  unblocked: count.optional(),
  letThrough: count.optional(),
  families: families.optional(),
  scope: z.enum(AGW_JOIN_SCOPES).optional(),
  /**
   * The verdicts of listed ids as the import that graded the row resolved them from raw records, seed
   * included (#3718 review F1). The WAF row that held a block may be cut by the floor or the cap; the
   * merge chain ORs these into its recount, so a block seen at any import is never lost.
   */
  facts: factsSchema.optional(),
});

const wafPartSchema = z.object({
  gateway: z.string().max(AGW_GATEWAY_LEN),
  txns: z.array(agwWafFactSchema).max(AGW_TXNS_MAX),
  total: count,
  overflow: z.boolean(),
});

export const agwWafBlockSchema = wafPartSchema.extend({
  /**
   * Other gateways' verdicts, when correlation merged WAF rows of several gateways into one row (a WAF
   * row's description and asset do not name the gateway) — #3718 review F2.
   */
  others: z
    .array(wafPartSchema)
    .max(AGW_GATEWAYS_MAX - 1)
    .optional(),
});

export type AgwAccessBlock = z.infer<typeof agwAccessBlockSchema>;
export type AgwWafFact = z.infer<typeof agwWafFactSchema>;
export type AgwWafPart = z.infer<typeof wafPartSchema>;
export type AgwWafBlock = z.infer<typeof agwWafBlockSchema>;

/** Every gateway's part of a WAF block: its own first, then those correlation merged in. */
export const agwWafParts = (w: AgwWafBlock): AgwWafPart[] => [
  { gateway: w.gateway, txns: w.txns, total: w.total, overflow: w.overflow },
  ...(w.others ?? []),
];

/** A bounded, first-seen-first collector of per-gateway transaction ids. */
export interface AgwKeySet {
  /** False when the id did not fit (cap or gateway bound); a repeat is true and adds nothing. */
  add(gateway: string, txn: string): boolean;
  keys(): AgwKeys;
  readonly size: number;
}

export function agwKeySet(): AgwKeySet {
  const byGateway = new Map<string, { ids: string[]; seen: Set<string> }>();
  let size = 0;
  return {
    add(gateway, txn) {
      let g = byGateway.get(gateway);
      if (g?.seen.has(txn)) return true;
      if (size >= AGW_TXNS_MAX) return false;
      if (!g) {
        if (byGateway.size >= AGW_GATEWAYS_MAX) return false;
        g = { ids: [], seen: new Set() };
        byGateway.set(gateway, g);
      }
      g.seen.add(txn);
      g.ids.push(txn);
      size++;
      return true;
    },
    keys: () => Object.fromEntries([...byGateway].map(([gw, g]) => [gw, [...g.ids]])),
    get size() {
      return size;
    },
  };
}

const VERDICT_FIELDS = ["matched", "blocked", "allowed", "unblocked", "letThrough", "families"] as const;
const sameJson = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/**
 * Two readings of one access row (a re-import, or a correlated pair), as one block. Ids are unioned
 * first seen first up to the cap; `total` is the larger of the two and the union (a restatement never
 * adds). Two blocks that agree keep their verdict; otherwise the verdict is dropped and the merge
 * chain recomputes it from the surviving ids (agwJoinMerge.ts). Idempotent.
 */
export function unionAgwAccess(a: AgwAccessBlock, b: AgwAccessBlock): AgwAccessBlock {
  if (sameJson(a, b)) return a;
  const set = agwKeySet();
  let dropped = false;
  for (const block of [a, b])
    for (const [gw, ids] of Object.entries(block.keys))
      for (const t of ids) dropped = !set.add(gw, t) || dropped;
  const keys = set.keys();
  const total = Math.max(a.total, b.total, set.size);
  const overflow = a.overflow || b.overflow || dropped || total > set.size;
  const facts = unionAgwFacts(a.facts, b.facts, keys);
  const withFacts = facts ? { facts } : {};
  const verdict = (x: AgwAccessBlock) => [x.scope, ...VERDICT_FIELDS.map((f) => x[f])];
  if (a.scope && sameJson(keys, a.keys) && sameJson(verdict(a), verdict(b))) {
    const { facts: _f, ...rest } = a;
    return { ...rest, total, overflow, ...withFacts };
  }
  return {
    keys,
    total,
    overflow,
    success: a.success,
    ...(a.scope === "upload" || b.scope === "upload" ? { scope: "upload" as const } : {}),
    ...withFacts,
  };
}

const orFact = (x: AgwWafFact, y: AgwWafFact): AgwWafFact => ({
  t: x.t,
  f: [...new Set([...x.f, ...y.f])].sort().slice(0, FAMILIES_MAX),
  b: x.b || y.b,
  a: x.a || y.a,
});

/** Two rows' resolved verdicts, per transaction OR-ed, kept only for ids the row still lists. */
export function unionAgwFacts(
  a: AgwFactsByGateway | undefined,
  b: AgwFactsByGateway | undefined,
  keys: AgwKeys,
): AgwFactsByGateway | undefined {
  if (!a && !b) return undefined;
  const out: AgwFactsByGateway = {};
  for (const [gw, ids] of Object.entries(keys)) {
    const listed = new Set(ids);
    const byTxn = new Map<string, AgwWafFact>();
    for (const src of [a?.[gw], b?.[gw]])
      for (const v of src ?? []) {
        if (!listed.has(v.t)) continue;
        const cur = byTxn.get(v.t);
        byTxn.set(v.t, cur ? orFact(cur, v) : v);
      }
    if (byTxn.size) out[gw] = [...byTxn.values()];
  }
  return Object.keys(out).length ? out : undefined;
}

/** Two readings of one gateway's part: per transaction the facts are unioned. */
function unionWafPart(a: AgwWafPart, b: AgwWafPart): AgwWafPart {
  const at = new Map(a.txns.map((t, i) => [t.t, i] as const));
  const txns = [...a.txns];
  let dropped = false;
  for (const t of b.txns) {
    const i = at.get(t.t);
    if (i !== undefined) txns[i] = orFact(txns[i], t);
    else if (txns.length >= AGW_TXNS_MAX) dropped = true;
    else {
      at.set(t.t, txns.length);
      txns.push(t);
    }
  }
  return {
    gateway: a.gateway,
    txns,
    total: Math.max(a.total, b.total, txns.length),
    overflow: a.overflow || b.overflow || dropped,
  };
}

/**
 * Two WAF rows as one: per gateway, per transaction the facts are unioned. Rows of different gateways
 * (correlation can merge them) keep every gateway's part, up to AGW_GATEWAYS_MAX (#3718 review F2).
 */
export function unionAgwWaf(a: AgwWafBlock, b: AgwWafBlock): AgwWafBlock {
  if (sameJson(a, b)) return a;
  const parts = new Map(agwWafParts(a).map((p) => [p.gateway, p] as const));
  for (const p of agwWafParts(b)) {
    const cur = parts.get(p.gateway);
    if (cur) parts.set(p.gateway, unionWafPart(cur, p));
    else if (parts.size < AGW_GATEWAYS_MAX) parts.set(p.gateway, p);
  }
  const [main, ...others] = [...parts.values()];
  return { ...main, ...(others.length ? { others } : {}) };
}
