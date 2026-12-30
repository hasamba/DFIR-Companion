// Unusual sign-ins for people (#4386), read only: GET .../sign-in-leads for the dashboard panel.
// Computed from the case's person sign-in record, a page at a time. Writes nothing (so a closed or
// read-only case answers too), reads no timeline or super-timeline, calls no lookup service.

import { existsSync } from "node:fs";
import { setTimeout as delay, setImmediate as yieldToRequests } from "node:timers/promises";
import type { Express, Request, Response } from "express";
import type { AuthObservationCursor, AuthObservationStore } from "../analysis/authObservationStore.js";
import { enrichmentCountry, iocAsn } from "../analysis/geoMap.js";
import { namedLocationLookup } from "../analysis/namedLocations.js";
import { SignInLeadBuilder, type SignInLeadReport, type StoredGeo } from "../analysis/signInLeads.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { IOC } from "../analysis/stateTypes.js";
import { requestAbortSignal } from "../http/requestAbort.js";
import { caseReadRevision } from "../reports/reportLiteCache.js";
import type { RouteContext } from "./context.js";
import { hostScopeViewMemoFor } from "./hostScopeViewMemo.js";

/** Sign-ins one computation reads; past it the newest are reported as not checked. */
export const SIGN_IN_LEADS_BUDGET = 2_000_000;
/** Readings tried before the answer is "the case is changing". */
export const SIGN_IN_LEADS_ATTEMPTS = 3;

class CaseChanging extends Error {}
class Moved extends Error {}

/** Throws when the reading in progress is no longer worth finishing. */
type Unchanged = () => Promise<void>;

/** A write in flight has no revision; wait this long before the next attempt. */
const BUSY_WAIT_MS = 100;

/**
 * A reading that no write crossed. The pages are read one request at a time, so a write between two
 * of them would mix two states: that answer is thrown away, never returned and never kept. A client
 * that went away ends the reading.
 */
async function readUnchanged<T>(
  revision: () => Promise<string | null>,
  signal: AbortSignal,
  read: (unchanged: Unchanged) => Promise<T>,
): Promise<T> {
  for (let attempt = 0; attempt < SIGN_IN_LEADS_ATTEMPTS; attempt++) {
    signal.throwIfAborted();
    const before = await revision();
    if (before === null) {
      await delay(BUSY_WAIT_MS);
      continue;
    }
    const unchanged = async () => {
      signal.throwIfAborted();
      if ((await revision()) !== before) throw new Moved();
    };
    try {
      return await read(unchanged);
    } catch (err) {
      if (!(err instanceof Moved)) throw err;
    }
  }
  throw new CaseChanging("the case is changing, try again");
}

/** The GeoIP results the case already holds, by address. */
export function storedGeoLookup(iocs: readonly IOC[]): (ip: string) => StoredGeo | undefined {
  const byIp = new Map<string, StoredGeo>();
  for (const ioc of iocs) {
    if (ioc.type !== "ip" || !ioc.enrichments?.length) continue;
    const at = ioc.enrichments.find(
      (e) =>
        /geoip/i.test(`${e.source} ${e.provider ?? ""}`) && Number.isFinite(e.lat) && Number.isFinite(e.lon),
    );
    const country = enrichmentCountry(ioc);
    const asn = iocAsn(ioc);
    if (!country && !at && !asn) continue;
    byIp.set(ioc.value.trim().toLowerCase(), {
      ...(country ? { country } : {}),
      ...(at ? { lat: at.lat, lon: at.lon } : {}),
      ...(asn ? { asn } : {}),
    });
  }
  return (ip) => byIp.get(ip.toLowerCase());
}

async function computeSignInLeads(
  signIns: AuthObservationStore,
  stateStore: StateStore,
  caseId: string,
  unchanged: Unchanged,
): Promise<SignInLeadReport> {
  const state = await stateStore.loadOverview(caseId);
  await unchanged();
  const builder = new SignInLeadBuilder({
    geoOf: storedGeoLookup(state.iocs),
    namedAt: namedLocationLookup(state.namedLocations),
  });
  let after: AuthObservationCursor | undefined;
  let read = 0;
  for (;;) {
    const page = await signIns.personSignInPage(caseId, after);
    await unchanged(); // a crossed reading is dropped at once, not read to the end
    builder.add(page.signIns);
    read += page.signIns.length;
    if (!page.next) return builder.finish();
    if (read >= SIGN_IN_LEADS_BUDGET)
      return builder.finish(Math.max(0, (await signIns.personSignInCount(caseId)) - read));
    after = page.next;
    await yieldToRequests(); // a long computation leaves room for other requests
  }
}

export function registerSignInLeadRoutes(app: Express, ctx: RouteContext): void {
  // One case's last answer, kept until anything in the case changes (the read revision).
  const memo = hostScopeViewMemoFor<SignInLeadReport>(app);

  app.get("/cases/:id/sign-in-leads", async (req: Request, res: Response) => {
    const { authObservationStore, stateStore } = ctx.options;
    if (!authObservationStore || !stateStore)
      return res.status(501).json({ error: "sign-in record not configured" });
    const caseId = req.params.id;
    try {
      const database = stateStore.databasePath(caseId);
      const revision = () => caseReadRevision(ctx.store, database, caseId);
      const signal = requestAbortSignal(res);
      const compute = (unchanged: Unchanged) =>
        computeSignInLeads(authObservationStore, stateStore, caseId, unchanged);
      // A case with no database yet has no revision, and nothing that could change under a read.
      const report = await memo.read(
        caseId,
        revision,
        () => (existsSync(database) ? readUnchanged(revision, signal, compute) : compute(async () => {})),
        signal,
      );
      res.setHeader("Cache-Control", "private, no-cache");
      return res.status(200).json(report);
    } catch (err) {
      if (res.destroyed) return; // the client went away: nobody to answer
      if (err instanceof CaseChanging) return res.status(503).json({ error: err.message, changing: true });
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
