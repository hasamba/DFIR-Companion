// The Azure traffic analytics flow groups past DFIR_MAX_EVENTS (#3725). Ordinary (Info) groups go to
// the super-timeline — searchable, promotable, never read by the AI (CLAUDE.md §7) — instead of being
// dropped. Graded groups past the cap are NOT written: they stay out of the case and unseen by the
// record ledger, so raising DFIR_MAX_EVENTS and importing again still brings them into the forensic
// timeline.
//
// Written straight to the store, as the sandbox lab rows (platformImports.ts) and the streamed cloud
// import's super-routed rows (cloudStreamBatch.ts) are: put in the delta, up to 200,000 groups would be
// merged into the forensic timeline only to be demoted out of it again. Each row has the shape the kept
// rows get — the same delta schema parse, so an aggregated group keeps its count, end time, transfer and
// record group — plus the fields the merge would add.

import type { ForensicEvent, Severity } from "../stateTypes.js";
import { SEVERITY_RANK } from "../stateTypes.js";
import { deltaSchema } from "../responseSchema.js";
import { hasGradedSeverity } from "../severityFloor.js";
import type { SiemEvent } from "../siemImport.js";
import { stampAndLabelForWrite } from "../superWriteLabel.js";
import type { ImportContext } from "./importContext.js";
import { abortIfCancelled } from "./importState.js";

/** Rows per append: one worker message stays small even for a 200,000-group overflow. */
const SUPER_CHUNK = 5_000;

export interface OverflowWrite {
  /** Info groups past the cap, after the floor. */
  offered: number;
  /** Rows the store took that survived its cap (an already-held twin counts as not retained). */
  retained: number;
  /** Super-timeline rows the store's own cap evicted during these appends. */
  evicted: number;
  /** False when the case has no super-timeline store: nothing was written. */
  written: boolean;
  /** Info groups the import's minimum-severity floor removed. */
  floored: number;
  /** The groups now in the case, for the record ledger; empty when an eviction may take any. */
  settled: SiemEvent[];
}

type FloorRow = { severity: Severity; taggerRaisedFrom?: Severity };

/**
 * Whether the import's minimum-severity floor applies (#3757). The floor's "does this import grade at all"
 * gate is taken ONCE, over every group the import graded (kept and over the cap), as applySeverityFloor
 * would on the whole set: on the all-Info overflow alone it would always pass, and on the kept rows alone
 * it can miss the importer's own grades when rule-raised rows (#3753) took the kept slots.
 */
export function floorApplies(
  kept: readonly FloorRow[],
  overflow: readonly FloorRow[],
  minSeverity: Severity | undefined,
): boolean {
  if (!minSeverity || minSeverity === "Info") return false;
  return hasGradedSeverity(kept) || hasGradedSeverity(overflow);
}

const atOrAbove = <T extends FloorRow>(rows: readonly T[], min: Severity): T[] =>
  rows.filter((e) => SEVERITY_RANK[e.severity] <= SEVERITY_RANK[min]);

/** The kept rows at or above the floor, decided on the same row set as the over-cap rows. */
export function floorKept<T extends FloorRow>(
  kept: T[],
  overflow: readonly FloorRow[],
  minSeverity: Severity | undefined,
): T[] {
  return minSeverity && floorApplies(kept, overflow, minSeverity) ? atOrAbove(kept, minSeverity) : kept;
}

/** The Info groups past the cap, after the import's floor (the same decision as the kept rows). */
export function infoOverflow(
  kept: readonly SiemEvent[],
  overflow: readonly SiemEvent[],
  minSeverity: Severity | undefined,
): { rows: SiemEvent[]; floored: number } {
  const info = overflow.filter((e) => e.severity === "Info");
  const rows = minSeverity && floorApplies(kept, overflow, minSeverity) ? atOrAbove(info, minSeverity) : info;
  return { rows, floored: info.length - rows.length };
}

/** The rows as the store keeps them: the kept rows' delta schema, plus the merge's own fields. */
function superShape(
  rows: readonly SiemEvent[],
  idPrefix: string,
  label: string,
  source: string,
): ForensicEvent[] {
  const parsed = deltaSchema.parse({
    findings: [],
    iocs: [],
    mitreTechniques: [],
    forensicEvents: rows.map((e, i) => ({
      ...e,
      id: `${idPrefix}s${i + 1}`,
      sources: e.sources?.length ? e.sources : [source],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
  }).forensicEvents;
  return (parsed ?? []).map((e) => ({
    ...e,
    relatedFindingIds: [],
    sourceScreenshots: [label],
  }));
}

/** Prepare the rows (validates them before anything is written); `write` is the irreversible step. */
export function prepareOverflow(
  ctx: ImportContext,
  rows: SiemEvent[],
  floored: number,
  opts: { idPrefix: string; label: string; source: string; importedAt: string; signal?: AbortSignal },
): { write(caseId: string, keptRows: number): Promise<OverflowWrite> } {
  const events = superShape(rows, opts.idPrefix, opts.label, opts.source);
  return {
    async write(caseId, keptRows) {
      const store = ctx.opts.superTimelineStore;
      const base = { offered: rows.length, floored, retained: 0, evicted: 0 };
      if (!store || !events.length) return { ...base, written: false, settled: [] };
      let [retained, evicted] = [0, 0];
      // #4066: no settle reaches these, so they are stamped and labelled here.
      const labelled = await stampAndLabelForWrite(events, ctx.opts.stateStore, caseId, opts.importedAt);
      abortIfCancelled(opts.signal); // the last check: the first append is the commit point
      for (let at = 0; at < labelled.length; at += SUPER_CHUNK) {
        const r = await store.appendReporting(caseId, labelled.slice(at, at + SUPER_CHUNK));
        retained += r.retained;
        evicted += r.evicted.count;
      }
      // An eviction during these appends may have taken some of these rows, and so may the settle's
      // dual-write of the kept rows that follows this import (insertion order: these go before them).
      // Either way leave every one of them unseen, so a re-import can bring back what went (a possible
      // duplicate, never a loss).
      const room = !evicted && (await store.meta(caseId)).rows + keptRows <= store.max;
      return { ...base, retained, evicted, written: true, settled: room ? rows : [] };
    },
  };
}

/** The import note's clause for the over-cap groups; "" when there were none. */
export function overflowClause(
  overCap: Partial<Record<Severity, number>>,
  w: OverflowWrite | undefined,
): string {
  const graded = Object.entries(overCap)
    .filter(([sev]) => sev !== "Info")
    .map(([sev, n]) => `${n} ${sev}`)
    .join(", ");
  const parts: string[] = [];
  if (w && w.offered) {
    parts.push(
      `${w.offered} Info flow group(s) over the event cap (DFIR_MAX_EVENTS) sent to the super-timeline ` +
        `(searchable, not read by the AI)` +
        (w.written ? "" : " (NOT written — no super-timeline store configured)") +
        (w.evicted ? `; the super-timeline cap evicted ${w.evicted} row(s) on the way` : "") +
        (w.written && !w.settled.length
          ? `; the super-timeline is at its cap, so these groups are not marked imported and a ` +
            `re-import can bring back any the cap drops`
          : ""),
    );
  }
  if (w?.floored) parts.push(`${w.floored} Info flow group(s) over the event cap below the minimum severity`);
  if (graded)
    parts.push(`graded flow groups over the event cap (raise DFIR_MAX_EVENTS to keep them): ${graded}`);
  return parts.join(", ");
}
