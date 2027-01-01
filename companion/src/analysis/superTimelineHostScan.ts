// The host-scope evidence scan's own read of the super-timeline: only the fields
// collectRawHostEvidence counts, picked out by SQLite. Parsing each whole row in the worker and
// copying it to the main thread took ~9 s for 100,000 rows; these fields are ~5 % of the text.
//
// The worker sends the slim form only for a row whose envelope is at the current version, where
// upgradeForensicEvent changes none of these fields. Any other row arrives whole and is upgraded
// here, so the collected evidence is the same as over eventBatches.
import { CANONICAL_EVENT_SCHEMA_VERSION, upgradeForensicEvent } from "./canonicalEvent.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import type { SuperScanCursor } from "./superTimelineScan.js";
import type { ForensicEvent } from "./stateTypes.js";

/** The parts of a row the raw collection (hostScopeAggregate.ts) reads, and all this scan reads from disk. */
export type HostEvidenceFields = Pick<
  ForensicEvent,
  "id" | "asset" | "timestamp" | "severity" | "sources" | "relatedFindingIds"
> & {
  canonical?: {
    session?: { terminal?: string };
    target?: { kind?: string; name?: string };
    network?: { source?: { hostname?: string }; destination?: { hostname?: string } };
  };
};

/** Rows in one page: scanSuper's own batch, so a page of whole (older) rows parses in a short slice. */
export const HOST_EVIDENCE_PAGE_ROWS = 1_000;

interface HostEvidencePage {
  rows: string[];
  nextCursor: SuperScanCursor | null;
}

/** Every field the collector reads, so a field added there must be sent by the worker too. */
type SlimRow = { [K in keyof Required<HostEvidenceFields>]: HostEvidenceFields[K] };

/** The slim form is a JSON array in the worker's column order (hostEvidencePage); a whole row is an object. */
function toEvent(text: string): HostEvidenceFields {
  if (!text.startsWith("[")) return upgradeForensicEvent(JSON.parse(text) as ForensicEvent);
  const [id, asset, timestamp, severity, sources, relatedFindingIds, terminal, target, source, destination] =
    JSON.parse(text);
  const slim: SlimRow = {
    id,
    asset: asset ?? undefined,
    timestamp,
    severity,
    sources: sources ?? undefined,
    relatedFindingIds,
    canonical: {
      session: { terminal: terminal ?? undefined },
      target: target ?? undefined,
      network: {
        source: { hostname: source ?? undefined },
        destination: { hostname: destination ?? undefined },
      },
    },
  };
  return slim;
}

/** Every super-timeline row in the store's order. Call after the case is migrated. */
export async function* hostEvidencePages(dbPath: string): AsyncGenerator<HostEvidenceFields[]> {
  let cursor: SuperScanCursor | null = null;
  do {
    const page: HostEvidencePage = await caseSqliteWorker.request<HostEvidencePage>({
      op: "hostEvidencePage",
      dbPath,
      query: { ...cursor, limit: HOST_EVIDENCE_PAGE_ROWS, schemaVersion: CANONICAL_EVENT_SCHEMA_VERSION },
    });
    if (page.rows.length) yield page.rows.map(toEvent);
    cursor = page.nextCursor;
  } while (cursor);
}
