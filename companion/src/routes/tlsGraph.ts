import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { caseOpenState } from "./caseOpenState.js";
import { buildTlsCaseGraph, tlsCaseGraphRow, type TlsCaseGraphEventShape } from "../analysis/tlsCaseGraph.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import type { SuperTimelineStore } from "../analysis/superTimelineStore.js";
import { abortError } from "../analysis/abortable.js";
import type { RouteContext } from "./context.js";

/**
 * The TLS relationship graph across every upload and sensor in the case (#997, cross-upload half).
 *   - GET /cases/:id/tls-graph
 *
 * READS forensic ∪ super-timeline: every TLS-graph row is Info, so after the demote it lives in the
 * super-timeline. This is a plain analyst-facing read with no AI synthesis in its call graph — the
 * same recipe routes/resolverEndpointIdentity.ts (#1243) and threatIntel.ts's ioc-provenance routes
 * use, not the AI-boundary promotion pattern viewSummary needs. Never persisted; nothing here
 * contacts any observed infrastructure. The super-timeline half — the TLS-graph rows cut down to
 * what the graph reads — is reused until those rows change (#3507); the forensic half is read
 * fresh on every call and goes first, as before, because the graph keeps the first metadata it sees.
 */

/** The memo name. Bump the suffix when the kept row shape changes. */
const TLS_GRAPH_SCAN = "tls-graph-rows-v1";
/** TLS-graph rows above which the scan's rows are returned but not kept. */
const MAX_CACHED_TLS_GRAPH_ROWS = 20_000;

function superTlsRows(
  store: SuperTimelineStore,
  caseId: string,
  signal: AbortSignal,
): Promise<TlsCaseGraphEventShape[]> {
  const reduce = async (batches: AsyncIterable<ForensicEvent[]>): Promise<TlsCaseGraphEventShape[]> => {
    const rows: TlsCaseGraphEventShape[] = [];
    for await (const batch of batches) {
      // #2128: a gone client stops this caller's scan at the next batch, and it is not kept.
      if (signal.aborted) throw abortError();
      for (const e of batch) {
        const row = tlsCaseGraphRow(e);
        if (row) rows.push(row);
      }
    }
    return rows;
  };
  return store.memoizeScan(caseId, TLS_GRAPH_SCAN, reduce, {
    cacheable: (rows) => rows.length <= MAX_CACHED_TLS_GRAPH_ROWS,
  });
}

export function registerTlsGraphRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;
  app.get("/cases/:id/tls-graph", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      const caseId = req.params.id;
      const signal = requestAbortSignal(res);
      const [state, superEvents] = await Promise.all([
        caseOpenState(ctx.store, options.stateStore).load(caseId, { signal }),
        // #2128: the scan takes the signal too, so it stops with its sibling load for a gone client.
        options.superTimelineStore
          ? superTlsRows(options.superTimelineStore, caseId, signal)
          : Promise.resolve<TlsCaseGraphEventShape[]>([]),
      ]);
      if (clientGone(res)) return; // #2121
      const graph = buildTlsCaseGraph([...state.forensicTimeline, ...superEvents]);
      return res.status(200).json({ ...graph, generated: new Date().toISOString() });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });
}
