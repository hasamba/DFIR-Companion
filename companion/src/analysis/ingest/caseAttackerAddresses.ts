// The addresses the analyst labelled `attacker` in this case, for the importers that grade on them
// (#4008). A label file that cannot be read does not stop an import: it is logged and read as empty.

import { attackerValues } from "../iocAttribution.js";
import type { ImportContext } from "./importContext.js";

export async function caseAttackerAddresses(
  ctx: ImportContext,
  caseId: string,
): Promise<ReadonlySet<string>> {
  const store = ctx.opts.iocAttributionStore;
  if (!store) return new Set();
  try {
    return attackerValues(await store.load(caseId));
  } catch (err) {
    console.warn(`[import] ${caseId}: IOC attribution labels not read:`, err);
    return new Set();
  }
}
