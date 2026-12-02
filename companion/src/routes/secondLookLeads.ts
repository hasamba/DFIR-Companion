import type { Express, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import { playbookTaskEvent, type NotificationEvent } from "../analysis/notifications.js";
import {
  collectionLeadDuplicate,
  collectionLeadTaskInput,
  type CollectionLeadDetail,
} from "../analysis/collectionLead.js";
import type { PlaybookTask } from "../analysis/playbook.js";
import type { RouteContext } from "./context.js";

/**
 * Second-look collection leads as playbook tasks (#3212).
 *
 * A request the second look could not answer from the raw archive is a collection lead. These two
 * routes list the last sweep's leads with whether each is already tracked, and turn one into an
 * ordinary custom Playbook task linked to the synthesis run that asked for it.
 *
 * NEITHER ROUTE READS THE SUPER-TIMELINE. A lead is a string the sweep already recorded on synth-meta;
 * listing and tracking it touch only synth-meta and the playbook (CLAUDE.md §7 boundary unchanged).
 *
 * THE BROWSER SENDS IDS ONLY — the sweep's timestamp and the lead's id. The title, description and
 * run link come from the server's record of that sweep, so a forged body cannot put words into a
 * task (the #1578 precedent). A tab showing an older sweep is refused rather than guessed at.
 *
 * IDEMPOTENT. The duplicate check and the write happen in one locked step of the playbook store, so
 * a second press, or two tabs pressing together, return the one task — 201 the first time, 200 after.
 */

interface LeadRow {
  id: string;
  request: string;
  source?: string;
  scope?: string; // what the search covered — host, window, terms — so same-worded leads differ on screen
  trackable: boolean;
  task: { id: string; shortId?: string; status: string } | null;
}

function taskRef(t: PlaybookTask): LeadRow["task"] {
  return { id: t.id, ...(t.shortId ? { shortId: t.shortId } : {}), status: t.status };
}

/** One readable line of what a lead searched: "host wkstn-a · terms srudb". */
function scopeLine(d: CollectionLeadDetail): string {
  const parts: string[] = [];
  if (d.host) parts.push(`host ${d.host}`);
  if (d.from || d.to) parts.push(`${d.from ?? "…"} to ${d.to ?? "…"}`);
  if (d.keywords.length) parts.push(`terms ${d.keywords.join(", ")}`);
  return parts.join(" · ");
}

/** Refuses a request that waited on the playbook lock while the case closed or the sweep changed. */
class TrackRefused extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const STALE = "The second look ran again (or was cleared) since this list loaded — refresh and try again.";

function readTrackBody(body: unknown): { sweptAt: string; leadId: string } | null {
  const b = (body ?? {}) as { sweptAt?: unknown; leadId?: unknown };
  if (typeof b.leadId !== "string" || !/^[0-9a-f]{16}$/.test(b.leadId)) return null;
  if (typeof b.sweptAt !== "string") return null;
  return { sweptAt: b.sweptAt, leadId: b.leadId };
}

export function registerSecondLookLeadRoutes(app: Express, ctx: RouteContext): void {
  const { store, options } = ctx;

  const dispatchNotify = (event: NotificationEvent): void => {
    if (!options.notifier) return;
    const url = options.dashboardBaseUrl
      ? `${options.dashboardBaseUrl.replace(/\/+$/, "")}/dashboard?caseId=${encodeURIComponent(event.caseId)}`
      : undefined;
    options.notifier
      .dispatch(event.url || !url ? event : { ...event, url })
      .catch((err) => ctx.serverLogger.info(`[notify] dispatch error: ${(err as Error).message}`));
  };

  app.get("/cases/:id/second-look/leads", async (req: Request, res: Response) => {
    if (!options.synthMetaStore || !options.playbookStore)
      return res.status(501).json({ error: "playbook not configured" });
    const caseId = req.params.id;
    if (!(await store.getCaseMeta(caseId).catch(() => null)))
      return res.status(404).json({ error: "case not found" });
    try {
      const sl = (await options.synthMetaStore.load(caseId)).secondLook;
      if (!sl) return res.status(200).json({ sweptAt: "", synthesizedAt: "", leads: [] });
      // The recorded words never depend on the playbook: if it cannot be read, the leads are still
      // listed, just not trackable until it can (no tracked state is guessed).
      let tasks: PlaybookTask[] | null = null;
      let trackingError = "";
      try {
        tasks = await options.playbookStore.load(caseId);
      } catch (err) {
        trackingError = `The Playbook could not be read (${(err as Error).message}), so tracking is off for now.`;
      }
      const byLead = new Map(
        (tasks ?? []).filter((t) => t.collectionLead).map((t) => [t.collectionLead!.leadId, t] as const),
      );
      // A sweep recorded before #3212 has the words only: listed, not trackable.
      const leads: LeadRow[] = sl.leadDetails
        ? sl.leadDetails.map((d) => {
            const t = byLead.get(d.id);
            return {
              id: d.id,
              request: d.reason,
              ...(d.source ? { source: d.source } : {}),
              scope: scopeLine(d),
              trackable: tasks !== null,
              task: t ? taskRef(t) : null,
            };
          })
        : sl.leads.map((reason) => ({ id: "", request: reason, trackable: false, task: null }));
      return res.status(200).json({
        sweptAt: sl.at,
        synthesizedAt: sl.origin?.synthesizedAt ?? "",
        leads,
        ...(trackingError ? { trackingError } : {}),
      });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/second-look/leads/track", async (req: Request, res: Response) => {
    if (!options.synthMetaStore || !options.playbookStore)
      return res.status(501).json({ error: "playbook not configured" });
    const caseId = req.params.id;
    const body = readTrackBody(req.body);
    if (!body) return res.status(400).json({ error: "send the sweep's sweptAt and a lead id" });
    if (!(await store.getCaseMeta(caseId).catch(() => null)))
      return res.status(404).json({ error: "case not found" });
    try {
      const sl = (await options.synthMetaStore.load(caseId)).secondLook;
      if (!sl || sl.at !== body.sweptAt) return res.status(409).json({ error: STALE });
      const detail = sl.leadDetails?.find((d) => d.id === body.leadId);
      if (!detail)
        return res.status(409).json({ error: "That is not a lead from the last second look — refresh." });

      const input = collectionLeadTaskInput(detail, {
        sweptAt: sl.at,
        ...(sl.origin ? { origin: sl.origin } : {}),
      });
      // Re-checked INSIDE the playbook lock: a press that queued behind another playbook write must
      // not land after the case closed or a new sweep replaced this one.
      const synthMeta = options.synthMetaStore;
      const precheck = async (): Promise<void> => {
        const meta = await store.getCaseMeta(caseId).catch(() => null);
        if (!meta) throw new TrackRefused(404, "case not found");
        if (meta.status === "closed" || meta.status === "archived")
          throw new TrackRefused(423, `Case "${caseId}" is ${meta.status} — reopen it before adding tasks`);
        if ((await synthMeta.load(caseId)).secondLook?.at !== body.sweptAt)
          throw new TrackRefused(409, STALE);
      };
      const { task, created } = await options.playbookStore.addUnlessPresent(
        caseId,
        input,
        collectionLeadDuplicate,
        precheck,
      );
      if (created) {
        options.onPlaybook?.(caseId);
        dispatchNotify(playbookTaskEvent(caseId, task, "added", new Date().toISOString()));
        void logActivity(options.activityLogStore, options.onActivity, caseId, {
          category: "playbook",
          action: "task-added",
          detail: `task added from a second-look collection lead: "${task.title}"`,
          targetType: "playbook-task",
          targetId: task.id,
        });
      }
      return res.status(created ? 201 : 200).json({ task, created });
    } catch (err) {
      if (err instanceof TrackRefused) return res.status(err.status).json({ error: err.message });
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
