// The rows a batched hunt artifact leaves out because the hunt's row budget is spent (#4384). With every
// super-timeline row kept they are written there, apart from the batch's own rows, so those keep their
// ids, IOC links and grades. Taken and written per batch: nothing is held past it, and the write is
// inside the run's rollback.

import type { ForensicEvent, Severity } from "../stateTypes.js";
import type { SiemEvent } from "../siemImport.js";
import { collectingBelowFloor, takeOverCap } from "../importOverCapScope.js";
import { floorKept } from "./azureTrafficOverflow.js";
import type { BulkImportSink } from "./velociraptorBulk.js";

/** This batch's rows under the budget's floor, held to the analyst's own floor like the kept ones. */
export function overBudgetRows(
  grouped: readonly SiemEvent[],
  minSeverity: Severity | undefined,
): SiemEvent[] {
  if (!collectingBelowFloor()) return [];
  const below = takeOverCap().parts.flatMap((p) => p.build());
  return floorKept(below, grouped, minSeverity);
}

/** Append them to the super-timeline; the number it took. */
export async function appendOverBudget(
  sink: BulkImportSink,
  caseId: string,
  rows: ForensicEvent[],
  fence: number | undefined,
): Promise<number> {
  if (!rows.length) return 0;
  const labelled = (await sink.openNamedLabel?.(caseId))?.(rows) ?? rows;
  const { retained } = await sink.appendSuper(caseId, labelled, fence);
  sink.onSuperTimeline?.(caseId);
  return retained;
}
