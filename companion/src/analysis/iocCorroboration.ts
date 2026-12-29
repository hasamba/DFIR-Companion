// IOC corroboration — for each IOC, the distinct set of TOOLS that observed that indicator.
// IOCs are deduped to one row per value (mergeDelta), but they don't carry sources themselves;
// the forensic EVENTS do (`sources`, tagged with the real tool name per import). So we derive
// corroboration by matching each IOC's value against the events: the same hash/IP/domain seen by
// e.g. both THOR and Velociraptor → "2 sources confirm". Pure + derived on read (like the asset
// graph / attack phases), so it never mutates persisted state.
//
// Matching is an INDEXED EXACT-TOKEN match (not substring): structured event fields
// (sha256/md5/srcIp/dstIp/path) plus indicator-shaped tokens extracted from the description are
// indexed once, then each IOC value is looked up. Exact-token equality avoids FALSE corroboration
// (e.g. "10.0.0.1" must not match inside "10.0.0.10"), which matters in DFIR — over-claiming that
// two tools agree is worse than missing a match. O(events·tokens + iocs), so it scales to the
// hundreds/thousands of IOCs a real case produces.

import type { ForensicEvent, IOC } from "./stateTypes.js";
import { independentToolCount } from "./observationCount.js";

const UNKNOWN_SOURCE = "unknown source";

// Indicator-shaped run of characters: covers IPs, domains, URLs, hashes, emails, and Win/Unix
// paths (so a full path token can match a path IOC). 3+ chars to skip trivial noise.
const TOKEN_RE = /[\w.@:/\\-]{3,}/g;

function realSources(e: ForensicEvent): string[] {
  return (e.sources ?? []).filter((s) => s && s !== UNKNOWN_SOURCE);
}

// Build value→sources index across all events, then look up each IOC value. Returns a map of
// iocId → sorted distinct source names, ONLY for IOCs that at least one sourced event references.
export function deriveIocSources(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
): Record<string, string[]> {
  if (iocs.length === 0 || events.length === 0) return {};
  const acc = createIocSourcesAccumulator(iocs);
  events.forEach((e, i) => acc.add(e, i));
  return acc.finish();
}

/** One event at a time, then the result (#3664): deriveIocSources and its yielding sibling share it. */
export interface IocEventAccumulator<R> {
  add(e: ForensicEvent, index: number): void;
  finish(): R;
}

export function createIocSourcesAccumulator(
  iocs: readonly IOC[],
): IocEventAccumulator<Record<string, string[]>> {
  // Only the IOCs' own values are indexed: a case holds far more distinct tokens than IOCs.
  const index = new Map<string, Set<string>>();
  for (const ioc of iocs) {
    const v = ioc.value.trim().toLowerCase();
    if (v.length >= 3) index.set(v, new Set<string>());
  }
  const add = (raw: string | undefined, sources: string[]): void => {
    const set = raw ? index.get(raw.trim().toLowerCase()) : undefined;
    if (set) for (const s of sources) set.add(s);
  };
  return {
    add(e) {
      const sources = realSources(e);
      if (sources.length === 0) return;
      add(e.sha256, sources);
      add(e.md5, sources);
      add(e.srcIp, sources);
      add(e.dstIp, sources);
      add(e.path, sources);
      const tokens = (e.description || "").match(TOKEN_RE);
      if (tokens) for (const t of tokens) add(t, sources);
    },
    finish() {
      const out: Record<string, string[]> = {};
      for (const ioc of iocs) {
        const v = ioc.value.trim().toLowerCase();
        if (v.length < 3) continue;
        const set = index.get(v);
        if (set && set.size > 0) out[ioc.id] = [...set].sort();
      }
      return out;
    },
  };
}

// iocId → how many tools observed the value INDEPENDENTLY (#3244): one record read by two parsers is
// one observation (observationCount.ts), so the 2+ cross-tool rules never credit a re-parse. Only the
// IOCs' own values are indexed, and each holds the matching event indices — never a per-token event
// list for the whole case. The tool NAMES (deriveIocSources) are unchanged: they are true.
export function deriveIocIndependentTools(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
): Record<string, number> {
  const acc = createIocIndependentAccumulator(iocs, events);
  if (!acc) return {};
  events.forEach((e, i) => acc.add(e, i));
  return acc.finish();
}

/** Undefined when there is nothing to count (no usable IOC value, or no event): the answer is {}. */
export function createIocIndependentAccumulator(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
): IocEventAccumulator<Record<string, number>> | undefined {
  const wanted = new Map<string, number[]>();
  for (const ioc of iocs) {
    const v = ioc.value.trim().toLowerCase();
    if (v.length >= 3) wanted.set(v, []);
  }
  if (wanted.size === 0 || events.length === 0) return undefined;
  return {
    add(e, i) {
      if (realSources(e).length === 0) return;
      const hit = new Set<string>();
      const add = (raw: string | undefined): void => {
        const key = raw?.trim().toLowerCase();
        if (key && wanted.has(key)) hit.add(key);
      };
      [e.sha256, e.md5, e.srcIp, e.dstIp, e.path].forEach(add);
      for (const t of (e.description || "").match(TOKEN_RE) ?? []) add(t);
      for (const k of hit) wanted.get(k)!.push(i);
    },
    finish() {
      const out: Record<string, number> = {};
      for (const ioc of iocs) {
        const idxs = wanted.get(ioc.value.trim().toLowerCase());
        if (idxs?.length) out[ioc.id] = independentToolCount(idxs.map((i) => events[i])).independent;
      }
      return out;
    },
  };
}

// Convenience for callers that want only the corroborated IOCs (2+ distinct tools).
export function corroboratedIocSources(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
): Record<string, string[]> {
  const all = deriveIocSources(iocs, events);
  const out: Record<string, string[]> = {};
  for (const [id, sources] of Object.entries(all)) if (sources.length >= 2) out[id] = sources;
  return out;
}
