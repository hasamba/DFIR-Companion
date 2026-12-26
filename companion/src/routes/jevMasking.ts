import { caseMasker, type CaseMasker } from "../analysis/ai/maskRequest.js";
import { keyRowContext, type ReadRawRows } from "../analysis/keyRowContext.js";
import { anonRevision } from "../analysis/anonRevision.js";
import { AnonControlStore } from "../analysis/anonControl.js";
import { CustomEntitiesStore } from "../analysis/anonEntities.js";
import { DiscoveredEntitiesStore } from "../analysis/anonDiscovered.js";
import { AnonMapStore } from "../analysis/anonMap.js";
import { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import { WatsonRosterNames } from "../analysis/ai/watson/rosterNames.js";
import type { ForensicEvent, InvestigationState } from "../analysis/stateTypes.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { CaseStore } from "../storage/caseStore.js";

/**
 * The Jev routes' masker (#2515): the SHARED masking step (ai/maskRequest.ts `caseMasker`), over the
 * case's own anonymization stores.
 *
 * AppOptions carries none of those stores — only the pipeline's options do — so building a masker from
 * the route options alone gave no anonymizer and sent every row in clear (#1934). These are stateless
 * file readers over the case store; the pipeline builds the same three over the same store.
 *
 * `maskedAt` is the anonymization revision read BEFORE the lists load (#1840): a request whose masked
 * body is older than the case's current revision is held, not sent.
 */
export interface JevMasking {
  readonly maskedAt: number;
  readonly masker: CaseMasker;
}

export function jevAnonStores(store: CaseStore) {
  return {
    anonStore: new AnonControlStore(store),
    customEntitiesStore: new CustomEntitiesStore(store),
    discoveredStore: new DiscoveredEntitiesStore(store),
    // #2657: Jev reuses the case's saved tokens. It does not save its own: its masker is used lazily
    // across many batches, so it cannot hold the map's lock, and its new tokens stay in that review.
    anonMapStore: new AnonMapStore(store),
    rawNamesStore: new WatsonRosterNames(new WatsonChatStore(store)), // Watson's roster (H3)
  };
}

/** The raw rows of a review (#4277): all it read, those it sends, and the read for the rows before them. */
export interface JevRawRows {
  readonly read: readonly ForensicEvent[];
  readonly sent: readonly ForensicEvent[];
  readonly query: ReadRawRows;
}

export async function jevMasking(
  store: CaseStore,
  caseId: string,
  state: InvestigationState,
  raw?: JevRawRows, // for the masker only
): Promise<JevMasking> {
  const maskedAt = anonRevision(caseId);
  const sendCtx = { log: getServerLogger(), opts: jevAnonStores(store) };
  const read = raw?.read ?? [];
  const known = [...state.forensicTimeline, ...read];
  const before = raw
    ? await keyRowContext(sendCtx.opts.anonStore, caseId, raw.sent, known, raw.query)
    : { rows: [], lines: [] };
  const rows = [...read, ...before.rows];
  const masker = await caseMasker(
    sendCtx,
    caseId,
    state,
    undefined,
    undefined,
    undefined,
    rows,
    before.lines,
  );
  return { maskedAt, masker };
}
