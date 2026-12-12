import type { Express, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import { FalsePositiveStore, filterFalsePositiveEvents } from "../analysis/falsePositive.js";
import { resolveHost } from "../analysis/hostAlias.js";
import { loadHostAliasIndex } from "../analysis/hostScopeLoad.js";
import {
  buildKevEntryCandidates,
  kevEntryTaskDescription,
  type KevEntryCandidateRow,
} from "../analysis/kevEntryCandidates.js";
import { buildKevSigmaEventMatches } from "../analysis/kevSigmaEventMatches.js";
import type { KevCatalog } from "../analysis/kev.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import { filterEventsByScope, ScopeStore } from "../analysis/scope.js";
import type { RouteContext } from "./context.js";

/**
 * KEV entry-point candidates (#3598) — derived on every read, nothing persisted:
 *   - GET  /cases/:id/kev-entry-points                — { catalogLoaded, rows[] }, each row with the
 *                                                        id of its Playbook task when one exists.
 *   - POST /cases/:id/kev-entry-points/:rowId/task     — add that row's collection step to the
 *                                                        Playbook (once; the title is the key).
 * The task text is built here from the server's own rows (the #1578 precedent): the browser sends an
 * id only. Events are the forensic timeline after the case scope and the false-positive filter, as
 * synthesis reads it; the super-timeline is never read.
 *
 * The GET also carries `sigmaMatches` (#3601): per event, the CVEs its matched Sigma rules name that
 * are on KEV — a KEV match, unlike the candidates. Built from the whole forensic timeline (a fact about
 * each event, as report §4.5.1 reads it), on the GET path only.
 */
export function registerKevEntryPointRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;

  interface Derived {
    catalogLoaded: boolean;
    rows: KevEntryCandidateRow[];
    catalog?: KevCatalog;
    timeline?: readonly ForensicEvent[];
  }

  async function rowsFor(caseId: string): Promise<Derived> {
    const catalog = options.kevStore ? await options.kevStore.loadCatalog() : undefined;
    if (!catalog || catalog.size === 0) return { catalogLoaded: false, rows: [] };
    const [state, markers, scope, aliasIndex] = await Promise.all([
      options.stateStore!.load(caseId),
      new FalsePositiveStore(store).peek(caseId),
      new ScopeStore(store).load(caseId),
      loadHostAliasIndex(
        {
          ...(options.assetOverridesStore ? { assetOverrides: options.assetOverridesStore } : {}),
          ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
        },
        caseId,
      ).catch(() => undefined),
    ]);
    const events = filterFalsePositiveEvents(filterEventsByScope(state.forensicTimeline, scope), markers);
    const rows = buildKevEntryCandidates(events, catalog, {
      ...(aliasIndex ? { resolveHost: (raw: string) => resolveHost(aliasIndex, raw) } : {}),
    });
    return { catalogLoaded: true, rows, catalog, timeline: state.forensicTimeline };
  }

  async function taskIdsByTitle(caseId: string): Promise<Map<string, string>> {
    if (!options.playbookStore) return new Map();
    const tasks = await options.playbookStore.load(caseId);
    return new Map(tasks.map((t) => [t.title, t.id] as const));
  }

  app.get("/cases/:id/kev-entry-points", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      const { catalogLoaded, rows, catalog, timeline } = await rowsFor(req.params.id);
      const tasks = await taskIdsByTitle(req.params.id).catch(() => new Map<string, string>());
      return res.status(200).json({
        catalogLoaded,
        rows: rows.map((r) => ({ ...r, taskId: tasks.get(r.taskTitle) ?? null })),
        sigmaMatches: catalog && timeline ? buildKevSigmaEventMatches(timeline, catalog) : [],
      });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/kev-entry-points/:rowId/task", async (req: Request, res: Response) => {
    if (!options.stateStore || !options.playbookStore)
      return res.status(501).json({ error: "playbook not configured" });
    const caseId = req.params.id;
    try {
      const row = (await rowsFor(caseId)).rows.find((r) => r.id === req.params.rowId);
      if (!row) return res.status(404).json({ error: "no such entry-point candidate in this case" });
      // Checked and written under the Playbook lock, so two tabs (or a retry) add it once.
      const { task, created } = await options.playbookStore.addUnlessPresent(
        caseId,
        { title: row.taskTitle, description: kevEntryTaskDescription(row) },
        (existing, input) => existing.title === input.title,
      );
      if (!created) return res.status(200).json({ taskId: task.id, created: false });
      options.onPlaybook?.(caseId);
      void logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: "playbook",
        action: "task-added",
        detail: `task added: "${task.title}"`,
        targetType: "playbook-task",
        targetId: task.id,
      });
      return res.status(201).json({ taskId: task.id, created: true });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
