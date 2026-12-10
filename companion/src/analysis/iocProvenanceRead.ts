// The two IOC-provenance reads behind GET /cases/:id/ioc-provenance and /ioc-provenance-chain.
//
// Both answer "which events name each IOC?" through the #1444 builders. With a store that exposes
// `loadOverview` + `iocProvenanceCandidates` (the real StateStore) the reads take the indexed path
// (#1452): the IOC keys and authoritative `extractedFrom` ids go to the case-SQLite worker, whose
// FTS term index hands back only the candidate rows — forensic first, then super, in the order the
// streaming path fed them — and the builders do the exact matching over those. The index yields a
// superset of the true matches, so the output is bit-for-bit the streaming result at the cost of
// the matches, not the case. A store without the two methods streams the whole super-timeline
// (~75 s of worker time on a capped 900k-row case).
//
// The dashboard asks for both on connect and after every `state` push, and a second dashboard asks
// again — so a request that arrives while the same case's computation is already in flight shares
// it (#1447). The slot is released when the computation settles, success or failure: the next
// request after that recomputes, because the data may have changed, and a failure is never handed
// to a later caller who did not see it.

import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import type { IocProvenanceCandidates } from "./stateStore.js";
import { classifyIocProvenance, createIocSeverityRankIndex, type IocProvenance } from "./iocProvenance.js";
import {
  assembleIocChain,
  createIocProvenanceChainBuilder,
  MAX_EXTRACTION_EVENTS,
  type IocProvenanceChain,
} from "./iocProvenanceChain.js";
import { requestIocGradedRows } from "./iocProvenanceGraded.js";
import { requestIocChainRows } from "./iocChainRowsRequest.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";

export interface IocProvenanceReadStores {
  stateStore: {
    load(caseId: string): Promise<InvestigationState>;
    loadOverview?(caseId: string): Promise<InvestigationState>;
    /** #3503: with loadOverview, the provenance badge reads only the Low+ rows from this database. */
    databasePath?(caseId: string): string;
    iocProvenanceCandidates?(
      caseId: string,
      keys: readonly string[],
      ids: readonly string[],
    ): Promise<IocProvenanceCandidates>;
  };
  superTimelineStore: { eventBatches(caseId: string): AsyncIterable<readonly ForensicEvent[]> } | undefined;
  /**
   * #3503: the case's exact read revision (reports/reportLiteCache.ts caseReadRevision), or null when
   * it cannot be known. With it, the provenance answer is kept while the revision has not moved.
   */
  revision?(caseId: string): Promise<string | null>;
}

/** The lookup the worker runs: the builders' own key rule, plus every authoritative extraction id. */
export function iocCandidateLookup(iocs: InvestigationState["iocs"]): { keys: string[]; ids: string[] } {
  const keys = new Set<string>();
  const ids = new Set<string>();
  for (const ioc of iocs) {
    const key = ioc.value.trim().toLowerCase();
    if (key.length >= 3) keys.add(key);
    for (const id of ioc.extractedFrom ?? []) ids.add(id);
  }
  return { keys: [...keys], ids: [...ids] };
}

export interface IocProvenanceReads {
  provenance(caseId: string): Promise<Record<string, IocProvenance>>;
  chains(caseId: string): Promise<Record<string, IocProvenanceChain>>;
  /** One IOC's chain (#3503), or null when the case holds no IOC with that id. */
  chain(caseId: string, iocId: string): Promise<IocProvenanceChain | null>;
}

export function createIocProvenanceReads(stores: IocProvenanceReadStores): IocProvenanceReads {
  const inFlight = {
    provenance: new Map<string, Promise<Record<string, IocProvenance>>>(),
    chains: new Map<string, Promise<Record<string, IocProvenanceChain>>>(),
    chain: new Map<string, Promise<IocProvenanceChain | null>>(), // keyed case + IOC (#3503)
  };

  function coalesced<T>(
    slots: Map<string, Promise<T>>,
    caseId: string,
    compute: () => Promise<T>,
  ): Promise<T> {
    const running = slots.get(caseId);
    if (running) return running;
    const promise = compute().finally(() => {
      if (slots.get(caseId) === promise) slots.delete(caseId);
    });
    slots.set(caseId, promise);
    return promise;
  }

  interface Builder<T> {
    add(events: readonly ForensicEvent[]): void;
    finish(): T;
  }

  // Indexed (#1452): the overview (iocs + findings, no forensic array), then only the candidate rows.
  async function lookup<T>(
    caseId: string,
    loadOverview: (caseId: string) => Promise<InvestigationState>,
    candidatesFor: NonNullable<IocProvenanceReadStores["stateStore"]["iocProvenanceCandidates"]>,
    seed: (state: InvestigationState) => Builder<T>,
  ): Promise<T> {
    const state = await loadOverview(caseId);
    const { keys, ids } = iocCandidateLookup(state.iocs);
    const cands = await candidatesFor(caseId, keys, ids);
    const builder = seed(state);
    builder.add(cands.forensic);
    builder.add(cands.super);
    return builder.finish();
  }

  // Load the case, seed a builder from it, then feed it the forensic timeline and every super batch.
  async function scan<T>(caseId: string, seed: (state: InvestigationState) => Builder<T>): Promise<T> {
    const state = await stores.stateStore.load(caseId);
    const builder = seed(state);
    builder.add(state.forensicTimeline);
    if (stores.superTimelineStore)
      for await (const batch of stores.superTimelineStore.eventBatches(caseId)) builder.add(batch);
    return builder.finish();
  }

  function read<T>(caseId: string, seed: (state: InvestigationState) => Builder<T>): Promise<T> {
    const { stateStore } = stores;
    if (stateStore.loadOverview && stateStore.iocProvenanceCandidates) {
      return lookup(
        caseId,
        stateStore.loadOverview.bind(stateStore),
        stateStore.iocProvenanceCandidates.bind(stateStore),
        seed,
      );
    }
    return scan(caseId, seed);
  }

  // #3503: one IOC's chain. The builders index events per key, so a builder seeded with only this
  // IOC holds exactly the events the all-IOC builder holds for it: the answer is that IOC's entry
  // in chains(), at the cost of one key's candidates instead of every IOC's.
  async function oneChain(caseId: string, iocId: string): Promise<IocProvenanceChain | null> {
    const { stateStore } = stores;
    if (!stateStore.loadOverview || !stateStore.iocProvenanceCandidates) {
      const chains = await scan(caseId, (state) => {
        const iocs = state.iocs.filter((i) => i.id === iocId);
        return createIocProvenanceChainBuilder(iocs, state.findings);
      });
      return chains[iocId] ?? null;
    }
    const state = await stateStore.loadOverview(caseId);
    const iocs = state.iocs.filter((i) => i.id === iocId);
    if (iocs.length === 0) return null;
    if (iocs.length === 1 && stateStore.databasePath)
      return slicedChain(state, iocs[0], stateStore.databasePath(caseId));
    const { keys, ids } = iocCandidateLookup(iocs);
    const cands = await stateStore.iocProvenanceCandidates(caseId, keys, ids);
    const builder = createIocProvenanceChainBuilder(iocs, state.findings);
    builder.add(cands.forensic);
    builder.add(cands.super);
    return builder.finish()[iocId] ?? null;
  }

  // #3528: the worker matches every candidate and returns only the rows the chain shows, plus the
  // count and the first/last time (caseSqliteWorkerIocChain.ts); a value named by nearly every row
  // used to clone ~400k rows here to keep 25. Same rule, same order, so the same chain. The case is
  // migrated: loadOverview ran first.
  async function slicedChain(
    state: InvestigationState,
    ioc: InvestigationState["iocs"][number],
    dbPath: string,
  ): Promise<IocProvenanceChain> {
    const { keys, ids } = iocCandidateLookup([ioc]);
    const slice = await requestIocChainRows<ForensicEvent>(dbPath, keys[0] ?? "", ids, MAX_EXTRACTION_EVENTS);
    // As the builder's finding index: a finding listed once per time it names the IOC.
    const citing = state.findings.flatMap((f) =>
      (f.relatedIocs || []).filter((id) => id === ioc.id).map(() => f),
    );
    return assembleIocChain(ioc, citing, {
      shown: slice.events.map(upgradeForensicEvent),
      total: slice.total,
      earliest: slice.earliest,
      latest: slice.latest,
      authoritative: slice.authoritative,
    });
  }

  // #3503: the last provenance answer, for one case, with the read revision it was built at. The
  // revision is read before and after the build; the answer is kept only when both match, so a write
  // that raced the build is never kept. Unknown revision (no database yet, a failed read): no keeping.
  let kept: { caseId: string; revision: string; value: Record<string, IocProvenance> } | null = null;
  const revisionOf = async (caseId: string): Promise<string | null> => {
    try {
      return stores.revision ? await stores.revision(caseId) : null;
    } catch {
      return null; // an unreadable revision only costs the cache, never the answer
    }
  };
  // #3503: with the real store, the overview and the Low+ rows (iocProvenanceGraded.ts): an Info row
  // ranks 0 and never makes an IOC detection-linked, so the answer equals the candidate path's.
  async function buildProvenance(caseId: string): Promise<Record<string, IocProvenance>> {
    const { stateStore } = stores;
    if (!stateStore.loadOverview || !stateStore.databasePath) {
      return read(caseId, (state) => {
        const index = createIocSeverityRankIndex(state.iocs);
        return {
          add: (events) => index.add(events),
          finish: () => classifyIocProvenance(state.iocs, index.finish()),
        };
      });
    }
    const state = await stateStore.loadOverview(caseId);
    const index = createIocSeverityRankIndex(state.iocs);
    if (state.iocs.length > 0) index.add(await requestIocGradedRows(stateStore.databasePath(caseId)));
    return classifyIocProvenance(state.iocs, index.finish());
  }

  // A request joins a running build only at the same revision: one that arrives after a write must
  // not be handed the answer built before it. Without a revision, by case as before (#1447).
  async function keptProvenance(caseId: string): Promise<Record<string, IocProvenance>> {
    const before = await revisionOf(caseId);
    if (before !== null && kept && kept.caseId === caseId && kept.revision === before) return kept.value;
    const slot = before === null ? caseId : `${caseId}\0${before}`;
    return coalesced(inFlight.provenance, slot, async () => {
      const value = await buildProvenance(caseId);
      if (before !== null && (await revisionOf(caseId)) === before)
        kept = { caseId, revision: before, value };
      return value;
    });
  }

  // Concurrent reads of one IOC's chain share one build, but only at the same read revision: a
  // refresh sent after a write must not be handed a chain built from the case before it. Unknown
  // revision: no sharing.
  async function oneChainShared(caseId: string, iocId: string): Promise<IocProvenanceChain | null> {
    const revision = await revisionOf(caseId);
    if (revision === null) return oneChain(caseId, iocId);
    return coalesced(inFlight.chain, `${caseId}\0${revision}\0${iocId}`, () => oneChain(caseId, iocId));
  }

  return {
    provenance: keptProvenance,
    chains: (caseId) =>
      coalesced(inFlight.chains, caseId, () =>
        read(caseId, (state) => createIocProvenanceChainBuilder(state.iocs, state.findings)),
      ),
    chain: oneChainShared,
  };
}
