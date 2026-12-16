import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";

/**
 * Fold cross-export copies of one Azure Activity operation before the synthesis prompt picks its
 * rows (#3708).
 *
 * One Activity Log record can reach a case twice: from the `AzureActivity` table and from an export
 * that writes the same operation upper-case (`MICROSOFT.COMPUTE/.../RUNCOMMAND/ACTION`). The importer
 * aggregates within one upload only and the two copies carry different record identities, so both
 * reach the forensic timeline and each took its own prompt seat. The prompt keeps one; the copy is
 * folded onto it, so a finding citing the kept row covers the copy and the coverage audit counts the
 * copy as read.
 *
 * Prompt-only and derived on read: the case, its timeline and every event id are untouched.
 *
 * CONSERVATIVE BY DESIGN. Hiding a distinct operation is worse than spending a seat twice, so a pair
 * folds only when ALL of these hold:
 *   - both rows are Azure Activity rows (first raw record `azure-activity`);
 *   - the same operation, full target resource id and caller (case-insensitive), all three present,
 *     and the same source IP (or none on both);
 *   - the same outcome and the same second;
 *   - both rows name their source export (`sourceArtifactHash`) and the exports differ;
 *   - each export holds exactly one row under that key (otherwise the match is ambiguous);
 *   - provider record ids, when both rows carry one in the same shape, are equal;
 *   - an aggregated row folds only with a copy of the same count and span.
 * The kept row is the severest, then the one with the most sources, then the earliest, then by id.
 */

export interface FoldedExportCopies {
  /** The input rows minus the folded copies, in input order. */
  events: ForensicEvent[];
  /** Kept row id -> the ids of the copies folded onto it. */
  copiesOf: Map<string, string[]>;
}

const lower = (s: string | undefined): string => (s ?? "").trim().toLowerCase();
const FULL_RESOURCE_ID = /^\/subscriptions\/[^/]+\/resourcegroups\/[^/]+\/providers\/./;

function foldKey(e: ForensicEvent): string | null {
  const c = e.canonical;
  if (!c || c.evidence?.rawRecords?.[0]?.source !== "azure-activity") return null;
  const action = lower(c.event?.action);
  const resource = lower(c.cloud?.resource);
  const caller = lower(c.actor?.name);
  const ip = lower(c.network?.source?.address);
  const ms = Date.parse(e.timestamp);
  // A full resource id only: a bare resource-group name would let two operations on different
  // resources of one group fold.
  if (!action || !FULL_RESOURCE_ID.test(resource) || !caller || Number.isNaN(ms)) return null;
  if (!c.evidence.sourceArtifactHash) return null;
  return [action, resource, caller, ip, c.event?.outcome ?? "", Math.floor(ms / 1000)].join("|");
}

const recordIdOf = (e: ForensicEvent): string => e.canonical?.evidence?.rawRecords?.[0]?.recordId ?? "";
const hashOf = (e: ForensicEvent): string => e.canonical?.evidence?.sourceArtifactHash ?? "";
const sevRank = (e: ForensicEvent): number => (SEVERITY_RANK as Record<string, number>)[e.severity] ?? 9;

/** Whether the rows of one key are unambiguous copies of one record, one per export. */
function areCopies(rows: readonly ForensicEvent[]): boolean {
  if (new Set(rows.map(hashOf)).size !== rows.length) return false;
  if (new Set(rows.map((e) => `${e.count ?? 1}|${e.endTimestamp ?? ""}`)).size !== 1) return false;
  // Record ids of the same shape must agree; ids of different shapes (one export lacks
  // eventDataId) cannot be compared and do not block the fold.
  const byShape = new Map<number, Set<string>>();
  for (const e of rows) {
    const id = recordIdOf(e);
    if (!id) continue;
    const shape = id.split("|").length;
    const ids = byShape.get(shape) ?? new Set<string>();
    ids.add(id.toLowerCase());
    byShape.set(shape, ids);
  }
  return [...byShape.values()].every((ids) => ids.size === 1);
}

const byKeeper = (a: ForensicEvent, b: ForensicEvent): number =>
  sevRank(a) - sevRank(b) ||
  (b.sources?.length ?? 0) - (a.sources?.length ?? 0) ||
  byEventTime(a, b) ||
  a.id.localeCompare(b.id);

/** Fold cross-export copies of one Azure Activity operation. Pure; the input is never mutated. */
export function foldExportCopies(events: readonly ForensicEvent[]): FoldedExportCopies {
  const byKey = new Map<string, ForensicEvent[]>();
  for (const e of events) {
    const key = foldKey(e);
    if (key === null) continue;
    const list = byKey.get(key);
    if (list) list.push(e);
    else byKey.set(key, [e]);
  }
  const copiesOf = new Map<string, string[]>();
  const folded = new Set<string>();
  for (const rows of byKey.values()) {
    if (rows.length < 2 || !areCopies(rows)) continue;
    const [kept, ...copies] = [...rows].sort(byKeeper);
    copiesOf.set(
      kept.id,
      copies.map((e) => e.id),
    );
    for (const e of copies) folded.add(e.id);
  }
  if (folded.size === 0) return { events: [...events], copiesOf };
  return { events: events.filter((e) => !folded.has(e.id)), copiesOf };
}
