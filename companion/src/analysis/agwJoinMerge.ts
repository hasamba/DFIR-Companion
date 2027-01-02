// The App Gateway access ↔ WAF join across uploads (#3718).
//
// In one upload the importer joins a request to its WAF verdict (appGatewayJoin.ts): an attack-family
// match is Medium + T1190, and a match that was not blocked, not allowed by a custom rule, on a request
// answered 2xx is High. A Log Analytics export puts AGWAccessLogs and AGWFirewallLogs in separate
// files, so the same rule has to hold whichever file arrives second:
//   - access file second: the parse is seeded with the WAF verdicts the case holds
//     (ingest/agwJoinSeed.ts), so the request is graded before the event cap and the severity floor;
//   - WAF file second: this merge-chain pass raises the access rows the forensic timeline holds.
// An access row in the super-timeline (Info) is never read: the import note counts those (owner
// decision on #3718 — no super-timeline read).
//
// Both sides are importer-stamped envelope blocks (canonicalAgwJoin.ts), never description text. A
// folded access row lists its requests' keys, so a row where only some were matched is raised and
// says "N of M". The import (appGatewayFold.ts) and this pass grade and word the row through ONE
// function (applyAgwJoin), so a seeded row this pass recomputes is byte-identical — no churn.
//
// The pass recomputes every row whose verdict is not its own upload's (scope "upload" is skipped), so
// a later WAF file can move "3 of 40" to "4 of 40". Grades only rise (the stored grade is kept when it
// is worse); a recount that finds no match leaves the row as it is, as the #3724 threat join keeps a
// raised flow whose threat row went away. The incremental merge holds every WAF row and every access
// row such a recount can change (mergeIndex.ts).

import { appendDerivedNote } from "./derivedNote.js";
import { worstSeverity, type Severity } from "./stateTypes.js";
import type { CanonicalEventEnvelope } from "./canonicalEvent.js";
import {
  agwKeyCount,
  agwWafParts,
  type AgwAccessBlock,
  type AgwFactsByGateway,
  type AgwKeys,
} from "./canonicalAgwJoin.js";

/** The registered note name (derivedNote.ts). */
export const AGW_VERDICT_MARKER = "[waf verdict:";
/** The bound on the case-wide verdict map (appGatewayJoin.ts TXN_MAX). */
const FACTS_MAX = 250_000;
const FAMILIES_MAX = 8;

/** One transaction's verdict: attack families, blocked, allowed by a custom rule. */
export interface AgwTxnFacts {
  f: readonly string[];
  b: boolean;
  a: boolean;
}

export interface AgwCounts {
  /** Transactions an attack-family rule matched. */
  matched: number;
  /** Of those, blocked. */
  blocked: number;
  /** Of those, allowed by a custom rule (the operator's own decision). */
  allowed: number;
  /** Of those, neither blocked nor allowed. */
  unblocked: number;
  /** Of the unblocked, on a row answered 2xx. */
  letThrough: number;
  families: string[];
}

/** A gateway's verdicts by transaction id, or undefined when the gateway has none. */
export type AgwFactsLookup = (gateway: string) => { get(txn: string): AgwTxnFacts | undefined } | undefined;

/**
 * Count a row's transactions against the verdicts. The block lists each id once per gateway (its
 * writers dedupe), so a transaction two WAF rules matched counts once: its facts are already merged.
 */
export function countAgw(keys: AgwKeys, lookup: AgwFactsLookup, success: boolean): AgwCounts {
  const out: AgwCounts = { matched: 0, blocked: 0, allowed: 0, unblocked: 0, letThrough: 0, families: [] };
  const fams = new Set<string>();
  for (const [gateway, ids] of Object.entries(keys)) {
    const facts = lookup(gateway);
    if (facts) for (const t of ids) countOne(out, fams, facts.get(t), success);
  }
  out.families = [...fams].sort().slice(0, FAMILIES_MAX);
  return out;
}

function countOne(out: AgwCounts, fams: Set<string>, v: AgwTxnFacts | undefined, success: boolean): void {
  if (!v?.f.length) return;
  out.matched++;
  for (const f of v.f) fams.add(f);
  if (v.b) out.blocked++;
  else if (v.a) out.allowed++;
  else {
    out.unblocked++;
    if (success) out.letThrough++;
  }
}

/** The in-upload rule's grade for these counts. */
export const agwGrade = (c: Pick<AgwCounts, "matched" | "letThrough">): Severity | undefined =>
  c.letThrough > 0 ? "High" : c.matched > 0 ? "Medium" : undefined;

/** The note's body: the verdict state, the families, and how many of the row's requests it covers. */
export function agwNoteBody(
  block: Pick<AgwAccessBlock, "keys" | "total" | "overflow">,
  c: AgwCounts,
): string {
  const state =
    c.letThrough > 0 || c.unblocked > 0
      ? "matched, not blocked"
      : c.blocked > 0
        ? "blocked"
        : "allowed by a custom rule";
  const words = `${state}${c.families.length ? `: ${c.families.join(", ")}` : ""}`;
  const of = block.overflow
    ? `${c.matched} of the ${agwKeyCount(block.keys)} requests checked (${block.total} in this row)`
    : `${c.matched} of ${block.total} request${block.total === 1 ? "" : "s"}`;
  return `${words}${c.letThrough > 0 ? " — answered 2xx" : ""} — ${of}; from a separate upload`;
}

// The note's own body never holds a bracket (family labels are a fixed list), so one match is one note.
// A match starts at the first space of its run; trying every later one read the run again each time.
const NOTE_RE = /(?<!\s)\s*\[waf verdict: [^\]]*\]/g;

/** The description with its one `[waf verdict:` note replaced (never a second one appended). */
export function withAgwNote(description: string, body: string): string {
  return appendDerivedNote(description.replace(NOTE_RE, ""), AGW_VERDICT_MARKER, body);
}

interface Gradable {
  severity: Severity;
  description: string;
  mitreTechniques: string[];
  canonical?: CanonicalEventEnvelope;
}

/** The stamped verdict equals the stored one (the keys are the same array by construction). */
function sameVerdict(a: AgwAccessBlock, b: AgwAccessBlock): boolean {
  return (
    a.scope === b.scope &&
    a.matched === b.matched &&
    a.blocked === b.blocked &&
    a.allowed === b.allowed &&
    a.unblocked === b.unblocked &&
    a.letThrough === b.letThrough &&
    (a.families ?? []).join("|") === (b.families ?? []).join("|")
  );
}

/**
 * The row graded by a verdict from another upload: the worse of its grade and the rule's, T1190, the
 * counts and scope "case" on its block, and its one note rewritten. The row itself when nothing
 * changes. `counts.matched` must be above 0.
 */
export function applyAgwJoin<T extends Gradable>(e: T, block: AgwAccessBlock, counts: AgwCounts): T {
  const grade = agwGrade(counts);
  if (!grade || !e.canonical) return e;
  const next: AgwAccessBlock = {
    keys: block.keys,
    total: block.total,
    overflow: block.overflow,
    success: block.success,
    matched: counts.matched,
    blocked: counts.blocked,
    allowed: counts.allowed,
    unblocked: counts.unblocked,
    letThrough: counts.letThrough,
    families: counts.families,
    scope: "case",
    ...(block.facts ? { facts: block.facts } : {}),
  };
  const severity = worstSeverity(e.severity, grade);
  const body = agwNoteBody(block, counts);
  const hasTechnique = e.mitreTechniques.includes("T1190");
  // The common case on every merge: the row already says exactly this (no note rewrite to compare).
  if (
    severity === e.severity &&
    hasTechnique &&
    sameVerdict(next, block) &&
    e.description.endsWith(`${AGW_VERDICT_MARKER} ${body}]`)
  )
    return e;
  const description = withAgwNote(e.description, body);
  if (severity === e.severity && description === e.description && hasTechnique && sameVerdict(next, block))
    return e;
  return {
    ...e,
    severity,
    description,
    mitreTechniques: hasTechnique ? e.mitreTechniques : [...e.mitreTechniques, "T1190"],
    canonical: { ...e.canonical, agwAccess: next },
  };
}

/** An access row a verdict from another upload can grade: listed ids, not graded in its own upload. */
export function isAgwJoinable(e: { canonical?: CanonicalEventEnvelope }): boolean {
  const b = e.canonical?.agwAccess;
  return !!b && b.scope !== "upload" && agwKeyCount(b.keys) > 0;
}

/** Every verdict the case's WAF rows carry, by gateway then transaction; several rows of one merge. */
export function agwCaseFacts(
  events: readonly { canonical?: CanonicalEventEnvelope }[],
): Map<string, Map<string, AgwTxnFacts>> {
  const out = new Map<string, Map<string, AgwTxnFacts>>();
  let size = 0;
  for (const e of events) {
    const w = e.canonical?.agwWaf;
    if (!w) continue;
    for (const part of w.others ? agwWafParts(w) : [w]) {
      let gw = out.get(part.gateway);
      for (const t of part.txns) {
        if (!gw) out.set(part.gateway, (gw = new Map()));
        const v = gw.get(t.t);
        if (v) gw.set(t.t, orFacts(v, t));
        else if (size < FACTS_MAX) {
          gw.set(t.t, { f: t.f, b: t.b, a: t.a });
          size++;
        }
      }
    }
  }
  return out;
}

/** One transaction's verdicts as one: families unioned, blocked or allowed by either. */
function orFacts(x: AgwTxnFacts, y: AgwTxnFacts): AgwTxnFacts {
  const f = y.f.every((v) => x.f.includes(v)) ? x.f : [...new Set([...x.f, ...y.f])].sort();
  return { f, b: x.b || y.b, a: x.a || y.a };
}

/** The verdicts a lookup holds for the ids `keys` lists, as an access row stores them (F1). */
export function agwFactsFor(keys: AgwKeys, lookup: AgwFactsLookup): AgwFactsByGateway | undefined {
  const out: AgwFactsByGateway = {};
  for (const [gw, ids] of Object.entries(keys)) {
    const facts = lookup(gw);
    if (!facts) continue;
    const kept = ids.flatMap((t) => {
      const v = facts.get(t);
      return v && (v.f.length || v.b || v.a)
        ? [{ t, f: [...v.f].slice(0, FAMILIES_MAX), b: v.b, a: v.a }]
        : [];
    });
    if (kept.length) out[gw] = kept;
  }
  return Object.keys(out).length ? out : undefined;
}

/** The case's verdicts with the row's own stored ones OR-ed in (a block cut from the case stays). */
function withRowFacts(lookup: AgwFactsLookup, own: AgwFactsByGateway): AgwFactsLookup {
  return (gw) => {
    const base = lookup(gw);
    const mine = own[gw];
    if (!mine?.length) return base;
    const byTxn = new Map(mine.map((v) => [v.t, v] as const));
    return {
      get(t: string) {
        const x = base?.get(t);
        const y = byTxn.get(t);
        return x && y ? orFacts(x, y) : (x ?? y);
      },
    };
  };
}

/** The row raised by the case's verdicts, or the row itself. */
export function raiseAgwRow<T extends Gradable>(e: T, lookup: AgwFactsLookup): T {
  if (!isAgwJoinable(e)) return e;
  const block = e.canonical!.agwAccess!;
  const counts = countAgw(
    block.keys,
    block.facts ? withRowFacts(lookup, block.facts) : lookup,
    block.success,
  );
  // No match: the row stays as it is — open, or as an earlier verdict raised it (only raises).
  if (!counts.matched) return e;
  return applyAgwJoin(e, block, counts);
}

/** The merge-chain pass: raise every joinable access row a WAF verdict the case holds matches. */
export function raiseCaseAgwJoins<T extends Gradable>(events: readonly T[]): T[] {
  const facts = agwCaseFacts(events);
  if (!facts.size) return [...events];
  const lookup: AgwFactsLookup = (gw) => facts.get(gw);
  return events.map((e) => raiseAgwRow(e, lookup));
}
