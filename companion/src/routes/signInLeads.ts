// Unusual sign-ins for people (#4386), read only: GET .../sign-in-leads for the dashboard panel.
// Computed from the case's person sign-in record, a page at a time. Writes nothing (so a closed or
// read-only case answers too), reads no timeline or super-timeline, calls no lookup service.

import type { Express, Request, Response } from "express";
import type { AuthObservationCursor, AuthObservationStore } from "../analysis/authObservationStore.js";
import { enrichmentCountry, iocAsn } from "../analysis/geoMap.js";
import { namedLocationLookup } from "../analysis/namedLocations.js";
import { SignInLeadBuilder, type SignInLeadReport, type StoredGeo } from "../analysis/signInLeads.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { IOC } from "../analysis/stateTypes.js";
import { caseReadRevision } from "../reports/reportLiteCache.js";
import type { RouteContext } from "./context.js";
import { hostScopeViewMemoFor } from "./hostScopeViewMemo.js";

/** Sign-ins one computation reads; past it the newest are reported as not checked. */
export const SIGN_IN_LEADS_BUDGET = 2_000_000;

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
): Promise<SignInLeadReport> {
  const state = await stateStore.loadOverview(caseId);
  const builder = new SignInLeadBuilder({
    geoOf: storedGeoLookup(state.iocs),
    namedAt: namedLocationLookup(state.namedLocations),
  });
  let after: AuthObservationCursor | undefined;
  let read = 0;
  for (;;) {
    const page = await signIns.personSignInPage(caseId, after);
    builder.add(page.signIns);
    read += page.signIns.length;
    if (!page.next) return builder.finish();
    if (read >= SIGN_IN_LEADS_BUDGET)
      return builder.finish(Math.max(0, (await signIns.personSignInCount(caseId)) - read));
    after = page.next;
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
      const report = await memo.read(
        caseId,
        () => caseReadRevision(ctx.store, stateStore.databasePath(caseId), caseId),
        () => computeSignInLeads(authObservationStore, stateStore, caseId),
      );
      res.setHeader("Cache-Control", "private, no-cache");
      return res.status(200).json(report);
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
