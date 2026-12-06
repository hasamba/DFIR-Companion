import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { requestAuthentication } from "../auth/types.js";
import { canonicalHostName } from "../analysis/hostAlias.js";
import { emptyHostFingerprint, type HostScopeLedger } from "../analysis/hostScope.js";
import { loadHostScopeView, caseTacticsOf, stateWithoutFalsePositives } from "../analysis/hostScopeLoad.js";
import type { OutOfScopeView } from "../analysis/hostScopeSpellings.js";
import { FalsePositiveStore } from "../analysis/falsePositive.js";
import type { HostScopeStatus } from "../analysis/hostScopeStore.js";
import { ScopeStore } from "../analysis/scope.js";
import type { IrisTactic } from "../analysis/mitreTactics.js";
import type { RouteContext } from "./context.js";
import { caseOpenState } from "./caseOpenState.js";
import { loadContainmentSummary } from "../analysis/containmentLoad.js";
import { containmentSources } from "./containment.js";

/**
 * Host scope & clearance ledger.
 *   - GET  /cases/:id/host-scope        — the derived ledger (never persisted), plus the analyst's
 *     containment states (#3230) as `containment`, read over the same shared case-open state.
 *   - POST /cases/:id/host-scope/:host  — record an analyst decision (append-only).
 *
 * `:id` needs no isValidCaseId check: createApp mounts createCaseIdGate() on `/cases/:id`.
 */
const DECIDABLE: readonly HostScopeStatus[] = [
  "unknown",
  "suspected",
  "confirmed",
  "cleared",
  "out-of-scope",
];
const NEEDS_REASON: readonly HostScopeStatus[] = ["cleared", "out-of-scope"];

export function registerHostScopeRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;
  // ScopeStore is not an AppOptions field — ReportWriterImpl constructs its own the same way.
  const scopeStore = new ScopeStore(ctx.store);
  const containment = containmentSources(ctx);
  // A read, never the legacy marker migration's write (see handoffLoad.ts).
  const falsePositiveStore = new FalsePositiveStore(ctx.store);
  const falsePositives = { load: (caseId: string) => falsePositiveStore.peek(caseId) };

  async function context(caseId: string): Promise<{
    window: { start: string | null; end: string | null };
    tactics: IrisTactic[];
  }> {
    const [state, markers] = await Promise.all([
      options.stateStore!.load(caseId),
      falsePositives.load(caseId),
    ]);
    // The same false-positive view the ledger judges (#3342), or every fingerprint reads as stale.
    return {
      window: await scopeStore.load(caseId),
      tactics: caseTacticsOf(stateWithoutFalsePositives(state, markers)),
    };
  }

  // Only the GET passes a signal: the POST reads the ledger to record a decision, and a closed tab
  // must not cut that write short (#2128). The GET also reads the shared case-open state (#2126).
  // The view adds the timeline's Hide out-of-scope spellings (#3344) — response-only, never in the
  // ledger the reports quote.
  async function view(
    caseId: string,
    signal?: AbortSignal,
  ): Promise<{ ledger: HostScopeLedger } & OutOfScopeView> {
    return loadHostScopeView(
      {
        state: signal ? caseOpenState(ctx.store, options.stateStore!) : options.stateStore!,
        superTimeline: options.superTimelineStore!,
        decisions: options.hostScopeStore!,
        scope: scopeStore,
        falsePositives,
        ...(options.assetOverridesStore ? { assetOverrides: options.assetOverridesStore } : {}),
        ...(options.hostDuplicateDismissalStore ? { dismissals: options.hostDuplicateDismissalStore } : {}),
        ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
      },
      caseId,
      { signal },
    );
  }

  function configured(res: Response): boolean {
    if (!options.hostScopeStore || !options.stateStore || !options.superTimelineStore) {
      res.status(501).json({ error: "host-scope store not configured" });
      return false;
    }
    return true;
  }

  app.get("/cases/:id/host-scope", async (req: Request, res: Response) => {
    if (!configured(res)) return;
    try {
      const signal = requestAbortSignal(res);
      // One shared case-open load (#2126) for both: started together, the second joins the first.
      const [{ ledger, ...outOfScope }, state] = await Promise.all([
        view(req.params.id, signal),
        caseOpenState(ctx.store, options.stateStore!).load(req.params.id, { signal }),
      ]);
      if (clientGone(res)) return; // #2121
      const summary = await loadContainmentSummary(containment, req.params.id, { state });
      return clientGone(res)
        ? undefined
        : res.status(200).json({ ...ledger, ...outOfScope, containment: summary });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/host-scope/:host", async (req: Request, res: Response) => {
    if (!configured(res)) return;
    const caseId = req.params.id;
    const host = canonicalHostName(req.params.host);
    const to = req.body?.to as HostScopeStatus;
    const reason = typeof req.body?.reason === "string" ? req.body.reason.trim().slice(0, 500) : "";

    if (!host) return res.status(400).json({ error: "host is required" });
    if (!DECIDABLE.includes(to)) {
      return res.status(400).json({ error: `to must be one of ${DECIDABLE.join(", ")}` });
    }
    if (NEEDS_REASON.includes(to) && !reason) {
      return res.status(400).json({ error: `a reason is required to record "${to}"` });
    }

    try {
      // Read the ledger first so the decision records the CURRENT evidence as its basis — otherwise
      // every decision would be flagged stale the moment it is written. A host the case holds no
      // evidence for still gets the deterministic empty-evidence fingerprint, so a legitimate
      // "decommissioned before the incident" call is not born needing review.
      const before = (await view(caseId)).ledger;
      const row = before.hosts.find((h) => h.name === host);
      const { window, tactics } = await context(caseId);

      await options.hostScopeStore!.append(caseId, {
        host,
        from: row?.effectiveStatus ?? "unknown",
        to,
        reason,
        analyst: requestAuthentication(req)?.identity.displayName ?? "local",
        at: new Date().toISOString(),
        basis: {
          sources: row?.sources ?? [],
          windowCovered: row?.eligibility.criteria.find((c) => c.id === "window-coverage")?.met ?? false,
          tacticsCovered: row?.eligibility.criteria.find((c) => c.id === "technique-coverage")?.met
            ? tactics
            : [],
          evidenceFingerprint: row?.fingerprint ?? emptyHostFingerprint(window, tactics),
        },
      });
      const { ledger, ...outOfScope } = await view(caseId);
      return res.status(200).json({ ...ledger, ...outOfScope });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
