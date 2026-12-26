import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

/** A hand-made row with the envelope an importer writes for a process start (#4269). */
export function typedStart(e: ForensicEvent): ForensicEvent {
  return {
    ...e,
    canonical: createCanonicalEvent({
      event: { category: "process", type: "start" },
      time: { observed: e.timestamp, normalized: e.timestamp },
      evidence: { rawRecords: [{ source: "test", locator: `row:${e.id}` }] },
      producer: { importer: "test", parserVersion: "1", mappingVersion: "1" },
    }),
  };
}
