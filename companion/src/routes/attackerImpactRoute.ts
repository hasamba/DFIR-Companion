import type { Express, Request, Response } from "express";
import { attackerImpact, readAttackerRaiseConfirm } from "../analysis/attackerAddressImpact.js";
import { maliciousAddresses } from "../analysis/entraAppCredentialSignIn.js";
import { resolveForensicMinSeverity } from "../analysis/forensicGate.js";
import { cleanAttributionValue, isIocAttributionLabel } from "../analysis/iocAttribution.js";
import { IocAttributionStore } from "../analysis/iocAttributionStore.js";
import type { RouteContext } from "./context.js";

const NO_LABEL = "none";

/**
 * GET /cases/:id/ioc-attribution/impact?value=&label= — what a label would change, asked before it is set
 * (#4029). Writes nothing. `confirmAbove` is how many changed rows the dashboard may change unasked.
 */
export function registerAttackerImpactRoute(app: Express, { store, options }: RouteContext): void {
  const labels = new IocAttributionStore(store);

  app.get("/cases/:id/ioc-attribution/impact", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const value = cleanAttributionValue(req.query.value);
    const label = req.query.label;
    if (!value || !(label === NO_LABEL || isIocAttributionLabel(label)))
      return res.status(400).json({ error: "value and label are required (label: a label name, or none)" });
    const { stateStore, superTimelineStore, forensicGateControlStore } = options;
    if (!stateStore) return res.status(503).json({ error: "this server keeps no case state" });
    try {
      const gate = await forensicGateControlStore?.load(caseId);
      const impact = await attackerImpact(
        {
          store: stateStore,
          labels: await labels.load(caseId),
          min: resolveForensicMinSeverity(gate?.minSeverity, process.env.DFIR_FORENSIC_MIN_SEVERITY),
          malicious: async () =>
            maliciousAddresses((await stateStore.loadOverview(caseId)).iocs, new Date().toISOString()),
          ...(superTimelineStore
            ? {
                superRows: (id, address, signal) =>
                  superTimelineStore.eventBatchesWithText(id, address, signal),
              }
            : {}),
        },
        caseId,
        value,
        label === NO_LABEL ? null : label,
      );
      return res.status(200).json({ ...impact, confirmAbove: readAttackerRaiseConfirm() });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
