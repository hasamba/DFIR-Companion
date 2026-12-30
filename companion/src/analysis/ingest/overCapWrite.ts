// Writes the rows an import's row limit cut to the super-timeline (#4384; importOverCapScope.ts says when
// they are collected): searchable, promotable, never read by the AI (CLAUDE.md §7).
//
// Written BEFORE the merge, as the Azure over-cap groups are (azureTrafficOverflow.ts): a write that fails
// fails the import, so nothing is lost in silence, and importing the file again dedups by content against
// what was written. The record ledger never sees these rows, so raising DFIR_MAX_EVENTS and importing again
// still brings them into the forensic timeline.

import { randomUUID } from "node:crypto";
import { SEVERITY_RANK, type ForensicEvent, type Severity } from "../stateTypes.js";
import { deltaSchema } from "../responseSchema.js";
import { hasGradedSeverity } from "../severityFloor.js";
import { takeOverCap } from "../importOverCapScope.js";
import { placeDelta } from "../importRecordPlaces.js";
import { stampAndLabelForWrite } from "../superWriteLabel.js";
import type { SiemEvent } from "../siemImport.js";
import type { ImportContext } from "./importContext.js";

type Delta = ReturnType<typeof deltaSchema.parse>;

/** Rows shaped and appended at a time: one worker message, and one validation, stays small. */
const CHUNK = 5_000;

const contentKey = (e: { timestamp?: string; description: string; asset?: string }): string =>
  `${e.timestamp ?? ""}\u0000${e.description}\u0000${e.asset ?? ""}`;

function shape(
  rows: readonly SiemEvent[],
  ids: { prefix: string; from: number },
  label: string,
  sources: string[],
): ForensicEvent[] {
  const parsed = placeDelta(
    deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: rows.map((e, i) => ({
        ...e,
        id: `${ids.prefix}${ids.from + i + 1}`,
        sources: e.sources?.length ? e.sources : sources,
      })),
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    }),
  );
  return (parsed.forensicEvents ?? []).map((e) => ({
    ...e,
    relatedFindingIds: [],
    sourceScreenshots: [label],
  }));
}

function bySeverity(rows: readonly { severity: Severity }[]): string {
  const counts = new Map<Severity, number>();
  for (const r of rows) counts.set(r.severity, (counts.get(r.severity) ?? 0) + 1);
  return [...counts]
    .sort(([a], [b]) => SEVERITY_RANK[a] - SEVERITY_RANK[b])
    .map(([severity, n]) => `${n} ${severity}`)
    .join(", ");
}

/** The collected rows at or above the import's floor that the import did not also keep. */
function rowsToWrite(delta: Delta): { rows: SiemEvent[]; observe: (n: number) => void } {
  const { rows, floor, debug } = takeOverCap();
  const observe = (n: number): void => debug?.observed("over_cap_in_super", n);
  if (!rows.length) return { rows, observe };
  // As the Azure overflow decides it: does this import grade at all, over kept and cut rows together.
  const floored =
    floor && (floor.keptGraded || hasGradedSeverity(rows))
      ? rows.filter((e) => SEVERITY_RANK[e.severity] <= SEVERITY_RANK[floor.min])
      : rows;
  const kept = new Set((delta.forensicEvents ?? []).map(contentKey));
  return { rows: floored.filter((e) => !kept.has(contentKey(e))), observe };
}

/**
 * Write what this import's row limit cut, and say so in its note. The same delta when nothing was
 * collected. Call inside the case's state lock, right before the merge.
 */
export async function writeOverCapRows(
  ctx: ImportContext,
  caseId: string,
  delta: Delta,
  at: { label: string; importedAt: string },
): Promise<Delta> {
  const store = ctx.opts.superTimelineStore;
  if (!store) return delta; // nowhere to write: the import's own note already counts the cut
  const { rows, observe } = rowsToWrite(delta);
  if (!rows.length) return delta;
  const sources = [...new Set((delta.forensicEvents ?? []).flatMap((e) => e.sources ?? []))];
  const prefix = `over-${randomUUID()}-`;
  for (let from = 0; from < rows.length; from += CHUNK) {
    const events = shape(rows.slice(from, from + CHUNK), { prefix, from }, at.label, sources);
    await store.appendReporting(
      caseId,
      await stampAndLabelForWrite(events, ctx.opts.stateStore, caseId, at.importedAt),
    );
  }
  observe(rows.length);
  return {
    ...delta,
    timelineNote:
      `${delta.timelineNote}; ${rows.length} row(s) over the import row limit are in the super-timeline only ` +
      `(searchable, not read by the AI): ${bySeverity(rows)}`,
  };
}
