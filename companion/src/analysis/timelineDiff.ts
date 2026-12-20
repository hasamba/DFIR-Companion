import type { ForensicEvent, Severity } from "./stateTypes.js";
import { shortHostKey } from "./hostShortKey.js";

// What changed in the forensic timeline across one import — primarily what the import ADDED.
// Imports assign fresh per-import event ids (a different idPrefix each time) and correlation may
// collapse re-imported duplicates, so we diff by normalized TIME + DESCRIPTION + SHORT HOST (the
// key correlate.ts uses for exact-duplicate matching) rather than by id: re-importing the same file
// then shows "no new events" instead of every row reappearing under a new id. The host is in the key
// (#3951) because correlation keeps one message at one second on three hosts as three rows; the short
// name (correlateHost.shortHost) so a row whose host gains its FQDN in a merge is not "removed + added".
// This is the timeline analog of findingsDiff.ts (which diffs findings by normalized title).

export interface DiffEvent {
  timestamp: string;
  description: string;
  severity: Severity;
  asset?: string; // present only when the row names a host (#3951)
}

export interface TimelineDiff {
  added: DiffEvent[]; // events present after, not before (what the import brought in)
  removed: DiffEvent[]; // events present before, not after (absorbed by correlation — rare)
}

const norm = (s: string): string =>
  String(s ?? "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");
/**
 * The normalized time|description[|short host] key both diffs compare on. A row with no host keeps
 * the two-part key; "|" is a row with no time and no description, whatever its host (skipped).
 */
export const keyOf = (e: { timestamp: string; description: string; asset?: unknown }): string => {
  const base = `${norm(e.timestamp)}|${norm(e.description)}`;
  const host = typeof e.asset === "string" ? shortHostKey(e.asset) : "";
  return host && base !== "|" ? `${base}|${host}` : base;
};

// Only these four fields are read, so an outline of the timeline (analysis/forensicRows.ts) diffs
// exactly like the full rows (#1874).
type DiffRow = Pick<ForensicEvent, "timestamp" | "description" | "severity" | "asset">;

/** The row as a diff shows it; `asset` only when the row names one, so host-less rows keep their shape. */
export const diffEventOf = (e: DiffRow): DiffEvent =>
  typeof e.asset === "string" && e.asset
    ? { timestamp: e.timestamp, description: e.description, severity: e.severity, asset: e.asset }
    : { timestamp: e.timestamp, description: e.description, severity: e.severity };

// First occurrence of each normalized key wins (keeps its displayed time/description/severity).
function byKey(events: readonly DiffRow[]): Map<string, DiffEvent> {
  const map = new Map<string, DiffEvent>();
  for (const e of events) {
    const key = keyOf(e);
    if (key === "|" || map.has(key)) continue; // skip fully-empty rows; first occurrence wins
    map.set(key, diffEventOf(e));
  }
  return map;
}

// Compute added / removed timeline events from `before` -> `after`.
export function diffTimeline(before: readonly DiffRow[], after: readonly DiffRow[]): TimelineDiff {
  const a = byKey(before);
  const b = byKey(after);
  const added: DiffEvent[] = [];
  const removed: DiffEvent[] = [];
  for (const [key, cur] of b) if (!a.has(key)) added.push(cur);
  for (const [key, prev] of a) if (!b.has(key)) removed.push(prev);
  return { added, removed };
}

// True when nothing changed — lets callers skip recording/rendering an empty diff.
export function isEmptyTimelineDiff(diff: TimelineDiff): boolean {
  return diff.added.length === 0 && diff.removed.length === 0;
}

// Resolve the FULL ForensicEvents an import added, from the after-state. `diffTimeline` intentionally
// returns lossy {timestamp,description,severity,asset} DiffEvents (keyed by normalized time+description+host), but
// the super-timeline needs the complete events (ids, sources, hashes, asset…). Match the after-state's
// events back against the added keys — one per added key (first occurrence wins, mirroring `byKey`), so
// a re-import that added nothing yields nothing.
export function addedForensicEvents(after: readonly ForensicEvent[], diff: TimelineDiff): ForensicEvent[] {
  if (!diff.added.length) return [];
  const wanted = new Set(diff.added.map(keyOf));
  const seen = new Set<string>();
  const out: ForensicEvent[] = [];
  for (const e of after) {
    const key = keyOf(e);
    if (wanted.has(key) && !seen.has(key)) {
      seen.add(key);
      out.push(e);
    }
  }
  return out;
}
