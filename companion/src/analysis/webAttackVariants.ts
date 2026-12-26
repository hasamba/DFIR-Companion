// The per-path attack-variant bound of the combined access-log importer (#930 item 3), moved out of
// combinedLogImport.ts (#3361) so that file stays under the size ceiling. Pure.

import { boundedAggKey } from "./aggKey.js";
import type { MappedEvent } from "./siemImport.js";
import { MAX_ATTACK_VARIANTS } from "./webRequestDecode.js";

// What the per-path attack-variant bound needs to know about a row (see parseCombinedLog).
export interface AttackMeta {
  /** The aggregation key with every variant segment removed — one per method|status|client|host|path. */
  base: string;
  /** …kept in its two halves, because the path is attacker-controlled and may contain a `|`. */
  prefix: string;
  path: string;
  families: string[];
  /** The row's variant identity: its attack payload digest and its unlabelled-trailer digest. */
  digest: string;
  /** True when an attack shape fired — an overflow row then names the families. */
  hasAttack: boolean;
  /** The description an overflow row takes, minus what it will be given. */
  overflowTail: string;
}

/** The overflow row's key segment and marker — family-independent, so the bound is one group per path. */
export const ATTACK_OVERFLOW = "attack:overflow";
/** …and the marker for rows whose only variant was an unlabelled trailer value. */
export const TRAILER_OVERFLOW = "trailer:overflow";

// Bound the number of attack VARIANTS one path may keep as separate rows (#930 item 3). Each
// distinct payload is its own aggregation key, so a scanner run with thousands of payloads on one
// path would otherwise be thousands of groups in the aggregator's map and its pre-cap sort. The
// first MAX_ATTACK_VARIANTS distinct payloads per base key stay verbatim; every later distinct one
// is rewritten onto ONE family-independent overflow key per base key (a key that named the
// families would be one overflow group per family combination — the bound handed back), and a
// final pass gives every overflow row the same description carrying the finished family union,
// so the aggregator's first-description-wins rule cannot hide part of it. The bound is per path:
// different paths are different evidence. Returns old key → overflow key for every rewritten row,
// so IOC provenance recorded under the old key (mergeRowIocs ran before this) can follow the row.
export function boundRecordVariants(
  mapped: MappedEvent[],
  meta: Map<MappedEvent, AttackMeta>,
): Map<string, string> {
  const seen = new Map<string, Set<string>>();
  const overflowFamilies = new Map<string, Set<string>>();
  const overflowCounts = new Map<string, number>();
  const overflowRows: Array<{ event: MappedEvent; base: string }> = [];
  for (const event of mapped) {
    const m = meta.get(event);
    if (!m) continue;
    // Attack-bearing and trailer-only rows are bounded SEPARATELY: sharing one budget let 65
    // benign trailer values consume it and fold the first real attack payload into a row the
    // family union then labelled a web-attack — one benign request claimed as an attack, one
    // attack's evidence lost.
    const budget = `${m.base}|${m.hasAttack ? "attack" : "trailer"}`;
    const digests = seen.get(budget) ?? new Set<string>();
    seen.set(budget, digests);
    if (digests.has(m.digest)) continue;
    if (digests.size < MAX_ATTACK_VARIANTS) {
      digests.add(m.digest);
      continue;
    }
    const fam = overflowFamilies.get(budget) ?? new Set<string>();
    for (const f of m.families) fam.add(f);
    overflowFamilies.set(budget, fam);
    overflowCounts.set(budget, (overflowCounts.get(budget) ?? 0) + 1);
    overflowRows.push({ event, base: budget });
  }
  const rewritten = new Map<string, string>();
  for (const { event, base } of overflowRows) {
    const m = meta.get(event)!;
    // The row's OWN kind decides its marker and words — never the base-wide family union.
    const families = m.hasAttack ? [...(overflowFamilies.get(base) ?? [])].sort().join(",") : "";
    // The prefix and the path come from the row, NOT from splitting `base` at its last `|`: the
    // path is attacker-controlled and a `|` in it would put the marker inside the path, colliding
    // with an ordinary row whose path merely contains the marker's text.
    const marker = m.hasAttack ? ATTACK_OVERFLOW : TRAILER_OVERFLOW;
    const overflowKey = boundedAggKey(`${m.prefix}|${marker}${m.path}`);
    rewritten.set(event.aggKey, overflowKey);
    event.aggKey = overflowKey;
    const what = m.hasAttack ? "distinct payloads" : "distinct appended trailer values";
    event.description =
      `${families ? `[web-attack: ${families}] ` : ""}` +
      `[overflow: ${what} beyond ${MAX_ATTACK_VARIANTS} on this path folded] ${m.overflowTail}`;
  }
  return rewritten;
}

/** Which row an attack payload belongs to, decided while a file is read (createAttackRows). */
export interface AttackRow {
  /** The attack part of the row's key: families and digest, "overflow", or "" without an attack. */
  segment: string;
  /** What the row says when further payloads share it, else "". */
  words: string;
}
export type AttackRows = (
  base: string,
  attack: { families: readonly string[]; digest: string } | null,
) => AttackRow;

const SHARED_WORDS =
  `overflow: more than ${MAX_ATTACK_VARIANTS} different payloads on this page: ` +
  "this row holds the further ones, of any attack shape";

/**
 * One import's payload counts, for an importer that is read in batches and so cannot rewrite its rows
 * afterwards as boundRecordVariants does (#4159). `base` names the page without the attack; the first
 * MAX_ATTACK_VARIANTS payloads on it, in file order, are rows of their own.
 */
export function createAttackRows(): AttackRows {
  const seen = new Map<string, Set<string>>();
  return (base, attack) => {
    if (!attack) return { segment: "", words: "" };
    const page = boundedAggKey(base);
    const known = seen.get(page) ?? new Set<string>();
    if (!known.has(attack.digest)) {
      if (known.size >= MAX_ATTACK_VARIANTS) return { segment: "overflow", words: SHARED_WORDS };
      seen.set(page, new Set([...known, attack.digest]));
    }
    return { segment: `${attack.families.join(",")}:${attack.digest}`, words: "" };
  };
}
