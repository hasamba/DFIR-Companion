import { executeHuntQuery } from "../../src/analysis/huntQueryExecutor.js";
import { parseHuntQuery } from "../../src/analysis/huntQueryParser.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

/** The descriptions of the imported rows the real hunt executor returns for `query`, in row order. */
export async function huntRows(rows: readonly SiemEvent[], query: string): Promise<string[]> {
  const events = rows.map((row, i): ForensicEvent => ({
    ...row,
    id: `e${i}`,
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
  const result = await executeHuntQuery({
    caseId: "c1",
    dataset: "forensic",
    parsed: parseHuntQuery(query),
    source: { readPage: async () => ({ events, nextCursor: null }) },
    limit: 100,
  });
  return result.events.map((e) => e.description);
}
