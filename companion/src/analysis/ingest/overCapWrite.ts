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
import { stampSourceArtifactHash } from "../canonicalArtifactHash.js";
import { takeOverCap } from "../importOverCapScope.js";
import { overCapKeptClause } from "../overCapClause.js";
import { placeDelta } from "../importRecordPlaces.js";
import { stampAndLabelForWrite } from "../superWriteLabel.js";
import type { SiemEvent } from "../siemImport.js";
import type { ImportContext } from "./importContext.js";

type Delta = ReturnType<typeof deltaSchema.parse>;

/** Rows shaped and appended at a time: one worker message, and one validation, stays small. */
const CHUNK = 5_000;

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

/** The one source-file hash the kept rows carry: a cut row states the same evidence. */
function sourceHashOf(delta: Delta): string | undefined {
  const hashes = new Set((delta.forensicEvents ?? []).map((e) => e.canonical?.evidence.sourceArtifactHash));
  hashes.delete(undefined);
  return hashes.size === 1 ? [...hashes][0] : undefined;
}

const describeCounts = (counts: ReadonlyMap<Severity, number>): string =>
  [...counts]
    .sort(([a], [b]) => SEVERITY_RANK[a] - SEVERITY_RANK[b])
    .map(([severity, n]) => `${n} ${severity}`)
    .join(", ");

/**
 * Write what this import's row limit cut, and say so in its note. The same delta when nothing was
 * collected. Call inside the case's state lock, right before the merge, on the delta as the importer
 * built it (its evidence pointers not yet moved to the uploaded file).
 */
export async function writeOverCapRows(
  ctx: ImportContext,
  caseId: string,
  delta: Delta,
  at: { label: string; importedAt: string },
): Promise<Delta> {
  const { parts, floor, debug } = takeOverCap();
  const store = ctx.opts.superTimelineStore;
  if (!store || !parts.length) return delta; // no store: the import's own note already counts the cut
  // As the Azure overflow decides it: does this import grade at all, over kept and cut rows together.
  const min = floor && (floor.keptGraded || parts.some((p) => p.graded)) ? floor.min : undefined;
  const sources = [...new Set((delta.forensicEvents ?? []).flatMap((e) => e.sources ?? []))];
  const hash = sourceHashOf(delta);
  const prefix = `over-${randomUUID()}-`;
  const counts = new Map<Severity, number>();
  let written = 0;
  for (const part of parts) {
    const built = part.build();
    const rows = min ? built.filter((e) => SEVERITY_RANK[e.severity] <= SEVERITY_RANK[min]) : built;
    for (let from = 0; from < rows.length; from += CHUNK) {
      const chunk = rows.slice(from, from + CHUNK);
      const stamped = hash ? stampSourceArtifactHash(chunk, "", hash) : chunk;
      const events = shape(stamped, { prefix, from: written }, at.label, sources);
      await store.appendReporting(
        caseId,
        await stampAndLabelForWrite(events, ctx.opts.stateStore, caseId, at.importedAt),
      );
      for (const e of chunk) counts.set(e.severity, (counts.get(e.severity) ?? 0) + 1);
      written += chunk.length;
    }
  }
  if (!written) return delta;
  debug?.observed("over_cap_in_super", written);
  return {
    ...delta,
    timelineNote:
      `${delta.timelineNote}; ${overCapKeptClause(written)} ` +
      `(searchable, not read by the AI): ${describeCounts(counts)}`,
  };
}
