import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { once } from "node:events";
import { logActivity } from "../analysis/activityLog.js";
import { mapForensicEvent, timesketchDate } from "../integrations/timesketch/timesketchMap.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import { sendPipelineError } from "./presidioApproval.js";
import { bodyTextList } from "./bodyTextList.js";
import { storedEventResolver } from "../analysis/eventAliasLookup.js";
import { eventAliasSource } from "../analysis/eventAliasRead.js";
import { taggerTagsForRows } from "../analysis/taggerRowTags.js";
import { tagTableLabels, type SuperLabelMap } from "../analysis/superTimeline.js";
import { SEARCH_TOTAL_CEILING } from "../analysis/forensicSearch.js";
import type { TagsStore } from "../analysis/tags.js";
import type { RouteContext } from "./context.js";
import { caseOpenStateOf, loadCaseOpenState } from "./caseOpenState.js";
import { collectRequestsView } from "../analysis/collectRequests.js";

// The pre-#2070 label map, { eventId: labels[] } over every event tag: now only the fallback for a
// case whose tag table cannot answer yet (tags.json not migrated).
async function eventTagLabelMap(tagsStore: Pick<TagsStore, "load">, caseId: string): Promise<SuperLabelMap> {
  const map: SuperLabelMap = {};
  for (const t of await tagsStore.load(caseId)) {
    if (t.targetType === "event") (map[t.targetId] ??= []).push(t.label);
  }
  return map;
}
import { registerHuntWorkbenchRoutes } from "./huntWorkbench.js";
import { registerSigmaCompileRoutes } from "./sigmaCompile.js";
import { answerCaseFailure } from "./archiveFailure.js";

/**
 * Timeline domain: the timeline VIEWS + EXPORTS derived from a case's state.
 *   - GET  /cases/:id/swimlane                    — forensic events grouped into visual lanes (no AI).
 *   - GET  /cases/:id/timeline-gaps               — suspiciously long silent periods (log-tampering leads).
 *   - POST /cases/:id/timeline-gaps/hypothesize   — AI hypotheses + shadow-artifact collections per gap.
 *   - GET  /cases/:id/collect-requests            — open collect requests: window coverage + copy text (#3231).
 *   - GET  /cases/:id/incident-timeline.csv       — forensic timeline as CSV (scope/legit filtered).
 *   - GET  /cases/:id/timeline.jsonl              — forensic timeline as Timesketch JSONL (filtered).
 *   - GET  /cases/:id/super-timeline              — the complete raw record, filter/paginate.
 *   - GET  /cases/:id/super-timeline.jsonl        — the complete raw record as Timesketch JSONL.
 *   - POST /cases/:id/super-timeline/label        — set analyst labels on a super-timeline row.
 *   - POST /cases/:id/super-timeline/promote      — pull raw events up into the analyzed timeline.
 *
 * Pure structural move out of createApp (see routes/system.ts for the conventions). Nothing here is
 * shared back with createApp beyond the stable ctx surface (options, serverLogger) and
 * one already-graduated member reused via ctx:
 *   - markConclusionsOutOfDate — called after /super-timeline/promote merges events into the forensic
 *     timeline, instead of starting a synthesis (#1599). No new graduations.
 *
 * BOUNDARY: the interleaved /cases/:id/dwell-windows routes (analysisGraph domain) and
 * /cases/:id/activity-log route (caseLifecycle domain) were intentionally LEFT in createApp — they
 * happen to sit between these handlers but belong to other domains. Likewise the other read-only
 * report projections around swimlane (phases, beacon-candidates, anomalies, host-ranking, etc.) stay
 * in createApp; only the timeline/super-timeline views + exports move here.
 */
export function registerTimelineRoutes(app: Express, ctx: RouteContext): void {
  registerHuntWorkbenchRoutes(app, ctx);
  registerSigmaCompileRoutes(app, ctx);
  const { options, markConclusionsOutOfDate } = ctx;
  // Module-private wrapper mirroring createApp's logLine (serverLogger.info), so the moved handler
  // bodies keep their original `logLine(...)` calls verbatim.
  const logLine = (msg: string): void => ctx.serverLogger.info(msg);

  // Swimlane data for the visual timeline chart — forensic events grouped into lanes by the
  // chosen groupBy axis (asset | severity | tactic). Derived on demand, no AI, same filtering.
  app.get("/cases/:id/swimlane", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    const groupBy =
      (req.query.groupBy as string) === "severity"
        ? "severity"
        : (req.query.groupBy as string) === "tactic"
          ? "tactic"
          : "asset";
    try {
      const data = await options.reportWriter.swimlane(req.params.id, groupBy, requestAbortSignal(res));
      return clientGone(res) ? undefined : res.status(200).json(data); // #1915: no answer for a gone client
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  // Timeline gaps (#83): suspiciously long silent periods in the forensic timeline — a complete gap
  // (every source dark) is the classic log-tampering signature, a partial gap a single-tool coverage
  // blindspot. Derived on demand, no AI, same scope/legitimate filtering as the report. Powers the
  // dashboard Timeline Gaps panel; thresholds DFIR_GAP_MIN_MINUTES / _DENSITY_FACTOR / _ACTIVE_HOURS.
  app.get("/cases/:id/timeline-gaps", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const gaps = await options.reportWriter.timelineGaps(req.params.id, requestAbortSignal(res));
      return clientGone(res) ? undefined : res.status(200).json(gaps); // #1915
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  // AI hypothesis generation for timeline gaps (#96): for each flagged silent period, hypothesise the
  // attacker activity that fits the surrounding events, and pair each gap with the deterministic
  // SHADOW-ARTIFACT collections (USN journal, SRUM, Prefetch, Amcache, …) that reconstruct the missing
  // window. Single text-only AI call, EPHEMERAL (no state change) — the dashboard shows the hypotheses +
  // collections for review, then deploys a chosen shadow-artifact collection via POST /velociraptor/hunt.
  // Needs an AI provider; does NOT need the Velociraptor API (the VQL is useful to copy even when off).
  app.post("/cases/:id/timeline-gaps/hypothesize", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for gap hypotheses" });
    try {
      const result = await options.pipeline.hypothesizeGaps(req.params.id);
      logLine(`[gaps] hypothesised ${result.hypotheses.length} timeline gap(s) for ${req.params.id}`);
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "hypothesize-gaps",
        detail: `hypothesized ${result.hypotheses.length} timeline gap(s)`,
      });
      return res.status(200).json(result);
    } catch (err) {
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Evidence gaps / known unknowns (investigation-guidance #9): the kill-chain phases with no covering
  // finding (each carrying a deterministic "collect X from host Y" directive), silent-window coverage
  // gaps, and lookalike-actor likely-next techniques. The SAME structured items the synthesis prompt
  // consumes, so the panel and the model see one list. Pure/offline; no AI, no Velociraptor required.
  app.get("/cases/:id/known-unknowns", async (req: Request, res: Response) => {
    if (!options.pipeline) return res.status(501).json({ error: "pipeline not configured" });
    try {
      const items = await options.pipeline.knownUnknownsForCase(
        req.params.id,
        requestAbortSignal(res),
        caseOpenStateOf(ctx),
      );
      return clientGone(res) ? undefined : res.status(200).json({ items }); // #2121
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  // Open collect requests (#3231): each one's UTC window, whether a later import covered it (open /
  // partial / satisfied), the period still missing, and the plain-text request for a third party.
  // Read-only, from the forensic timeline — the events the synthesis' satisfied check reads.
  app.get("/cases/:id/collect-requests", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      if (!(await ctx.store.caseExists(req.params.id)))
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      // #3506: the shared case-open read — no load of its own when the panels already read this revision.
      const state = await loadCaseOpenState(ctx, req.params.id, res);
      if (clientGone(res)) return;
      return res.status(200).json({ requests: collectRequestsView(state, state.forensicTimeline) });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  // Per-upload cloud coverage (#1063): what each CloudTrail/GCP/Azure/M365/Workspace upload in
  // this case states about itself, and the read-time absence caveats — the SAME structured summary
  // the synthesis prompt's cloud-coverage block consumes. Pure/offline; no AI call.
  app.get("/cases/:id/cloud-coverage", async (req: Request, res: Response) => {
    if (!options.pipeline) return res.status(501).json({ error: "pipeline not configured" });
    try {
      return res.status(200).json(await options.pipeline.cloudCoverageForCase(req.params.id));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Export just the incident (forensic) timeline as CSV, generated on demand from the
  // current state (same scope/legitimate filtering as the report) — no full report needed.
  app.get("/cases/:id/incident-timeline.csv", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const csv = await options.reportWriter.incidentTimelineCsv(req.params.id, requestAbortSignal(res));
      if (clientGone(res)) return; // #2119
      res.type("text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", 'attachment; filename="incident-timeline.csv"');
      res.setHeader("Cache-Control", "private, no-cache");
      return res.send(csv);
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  // Export the incident (forensic) timeline as Timesketch-compatible JSONL, generated on demand
  // from the current state (same scope/legitimate filtering as the report). Upload it into a
  // Timesketch sketch manually, or use the Push-to-Timesketch button below to do it in one click.
  app.get("/cases/:id/timeline.jsonl", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const jsonl = await options.reportWriter.timesketchJsonl(req.params.id, requestAbortSignal(res));
      if (clientGone(res)) return; // #2119
      res.type("application/x-ndjson; charset=utf-8");
      res.setHeader("Content-Disposition", 'attachment; filename="timesketch-timeline.jsonl"');
      res.setHeader("Cache-Control", "private, no-cache");
      return res.send(jsonl);
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  // Super-timeline: the complete record of every imported event (a copy of the forensic timeline +
  // raw host-triage artifacts routed here exclusively). Filter by time/origin/label + paginate.
  app.get("/cases/:id/super-timeline", async (req: Request, res: Response) => {
    if (!options.superTimelineStore) return res.status(501).json({ error: "super-timeline not configured" });
    const csv = (v: unknown): string[] =>
      String(v ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    // Capped at the safe-integer range: a larger offset reached SQLite's OFFSET as a non-integer and
    // the page answered 500 "datatype mismatch" (#3954). Past the end is an empty page.
    const num = (v: unknown): number | undefined => {
      const n = Number(v);
      return Number.isFinite(n) ? Math.min(n, Number.MAX_SAFE_INTEGER) : undefined;
    };
    try {
      // The Labels filter + labelsAvailable facet come from the case's event TAGS (unifying the
      // super-timeline's per-row labelling with the forensic timeline's tags), not the legacy per-event
      // label sidecar. The store reads them from the case's tag table in SQL (#2070) — loading every
      // tag into a map cost ~0.6 s per page on a tagger-heavy case. The map build stays as the fallback
      // for a tag table not migrated yet. When the tags store isn't wired, query() uses the sidecar.
      const tagsStore = options.tagsStore;
      const labelSource = tagsStore
        ? tagTableLabels(() => eventTagLabelMap(tagsStore, req.params.id))
        : undefined;
      const result = await options.superTimelineStore.query(
        req.params.id,
        {
          from: typeof req.query.from === "string" && req.query.from ? req.query.from : undefined,
          to: typeof req.query.to === "string" && req.query.to ? req.query.to : undefined,
          origins: csv(req.query.origins),
          exclude: csv(req.query.exclude),
          excludeHosts: csv(req.query.excludeHosts),
          labels: csv(req.query.labels),
          excludeLabels: csv(req.query.excludeLabels),
          taggedOnly: req.query.tagged === "1" || req.query.tagged === "true",
          starred: req.query.starred === "1" || req.query.starred === "true",
          search: typeof req.query.q === "string" ? req.query.q : undefined,
          excludeText: csv(req.query.excludeText),
          offset: num(req.query.offset),
          limit: num(req.query.limit),
          // The analyst's page only: a broad term stops counting at the forensic search's ceiling
          // and reports "10,000+" (#2069). Internal callers need the exact total and omit it.
          countCeiling: SEARCH_TOTAL_CEILING,
          // #3551: a client that left (a superseded panel load, a case switch) stops the text scan.
          signal: requestAbortSignal(res),
        },
        labelSource,
      );
      if (clientGone(res)) return;
      // Mark rows already pulled into the forensic timeline (promote's mergeDelta dedups by id, so
      // "promoted" means this event's id is already there) so the UI can show persistent state instead
      // of a fire-and-forget button that gives no lasting feedback.
      const rowIds = result.events.map((event) => event.id);
      const promotedIds = options.stateStore
        ? await options.stateStore.hasForensicEventIds(req.params.id, rowIds)
        : new Set<string>();
      // A promoted row correlation later folded into another event is still in the forensic timeline,
      // under the survivor's id (#1715) — it must not offer "Promote" again.
      const missing = rowIds.filter((id) => !promotedIds.has(id));
      const aliases = eventAliasSource(options.stateStore);
      const resolve = await storedEventResolver(aliases, req.params.id, missing);
      const events = result.events.map((e) => ({
        ...e,
        promoted: promotedIds.has(e.id) || resolve(e.id) !== e.id,
      }));
      // The automatic tagger's labels for this page's rows (#2059) — the tag list no longer carries them.
      const eventTaggerTags = await taggerTagsForRows(options.tagsStore, aliases, req.params.id, rowIds);
      if (clientGone(res)) return;
      return res.status(200).json({ ...result, events, eventTaggerTags });
    } catch (err) {
      if (clientGone(res)) return; // only a confirmed disconnect is silent
      return answerCaseFailure(res, err, req.params.id); // #3890: a damaged database is the named 409
    }
  });

  // Export the super-timeline (forensic timeline + raw host-triage artifacts) as Timesketch-
  // compatible JSONL, generated on demand from the full unfiltered store. NOT scope/false-positive
  // filtered — the super-timeline is the raw complete record (mirrors GET .../super-timeline).
  app.get("/cases/:id/super-timeline.jsonl", async (req: Request, res: Response) => {
    if (!options.superTimelineStore) return res.status(501).json({ error: "super-timeline not configured" });
    try {
      res.type("application/x-ndjson; charset=utf-8");
      res.setHeader("Content-Disposition", 'attachment; filename="timesketch-super-timeline.jsonl"');
      res.setHeader("Cache-Control", "private, no-cache");
      for await (const batch of options.superTimelineStore.eventBatches(req.params.id)) {
        for (const event of batch) {
          const mapped = mapForensicEvent(event);
          if (mapped && !res.write(`${JSON.stringify(mapped)}\n`)) {
            if (res.destroyed) return;
            await once(res, "drain");
          }
        }
      }
      return res.end();
    } catch (err) {
      if (res.headersSent) {
        res.destroy(err as Error);
        return;
      }
      // #3890: the failure is a JSON answer, not a .jsonl download.
      res.removeHeader("Content-Disposition");
      res.removeHeader("Content-Type");
      return answerCaseFailure(res, err, req.params.id);
    }
  });

  // What a Timesketch export would leave out (#957). Timesketch requires a time per event, so
  // both JSONL downloads and both pushes omit rows with no parseable one. The downloads stay
  // plain navigations — the browser streams them to disk, which a fetch-and-blob cannot match on a
  // large super-timeline — so the count comes from this request, made just before the download,
  // and the status line reports it. It is a preview of one scan: an import that lands between the
  // two requests can move it by the rows it added or evicted.
  app.get("/cases/:id/timesketch-omitted", async (req: Request, res: Response) => {
    const scope = req.query.scope === "super" ? "super" : "forensic";
    try {
      let events = 0;
      let omitted = 0;
      const count = (rows: Iterable<ForensicEvent>) => {
        for (const event of rows) timesketchDate(event.timestamp) ? events++ : omitted++;
      };
      if (scope === "super") {
        if (!options.superTimelineStore)
          return res.status(501).json({ error: "super-timeline not configured" });
        for await (const batch of options.superTimelineStore.eventBatches(req.params.id)) count(batch);
      } else {
        if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
        count(
          (await options.reportWriter.filteredState(req.params.id, false, requestAbortSignal(res)))
            .forensicTimeline,
        );
      }
      return clientGone(res) ? undefined : res.status(200).json({ scope, events, omitted }); // #2119
    } catch (err) {
      return clientGone(res) ? undefined : answerCaseFailure(res, err, req.params.id); // #3890
    }
  });

  app.post("/cases/:id/super-timeline/label", async (req: Request, res: Response) => {
    if (!options.superTimelineStore) return res.status(501).json({ error: "super-timeline not configured" });
    const eventId = typeof req.body?.eventId === "string" ? req.body.eventId.trim() : "";
    if (!eventId) return res.status(400).json({ error: "eventId is required" });
    // #3907: labels replace what is stored, so a missing or non-list body must not wipe them, and a
    // non-text entry is refused rather than stored as "1", "null" or "[object Object]".
    if (!Array.isArray(req.body?.labels))
      return res.status(400).json({ error: "labels must be a list of text; send [] to clear" });
    const parsed = bodyTextList(req.body.labels, "labels");
    if ("problem" in parsed) return res.status(400).json({ error: parsed.problem });
    const labels = parsed.list;
    try {
      if (!(await options.superTimelineStore.setLabels(req.params.id, eventId, labels)))
        return res.status(404).json({ error: "super-timeline event not found" });
      options.onSuperTimeline?.(req.params.id);
      return res.status(200).json({ eventId, labels });
    } catch (err) {
      return answerCaseFailure(res, err, req.params.id); // #3890
    }
  });

  // Promote selected super-timeline events into the forensic timeline so AI synthesizes them. The raw
  // super-timeline is never synthesized; this is how the analyst pulls the events that matter up into the
  // analyzed timeline. Delegates the merge to the pipeline (mergeDelta dedups by id → idempotent), then
  // re-synthesizes — with AI off that no-ops, but the state is still saved, exactly like every other
  // state-mutating route.
  app.post("/cases/:id/super-timeline/promote", async (req: Request, res: Response) => {
    if (!options.superTimelineStore) return res.status(501).json({ error: "super-timeline not configured" });
    if (!options.pipeline) return res.status(501).json({ error: "pipeline not configured" });
    const ids = Array.isArray(req.body?.eventIds) ? req.body.eventIds.map(String).filter(Boolean) : [];
    if (!ids.length) return res.status(400).json({ error: "eventIds is required" });
    try {
      const events: ForensicEvent[] = [];
      for (const id of ids) {
        const e = await options.superTimelineStore.get(req.params.id, id);
        if (e) events.push(e);
      }
      if (!events.length) return res.status(404).json({ error: "no matching super-timeline events" });
      await options.pipeline.promoteSuperTimeline(req.params.id, events, {
        importedAt: new Date().toISOString(),
        intent: "manual",
      });
      await markConclusionsOutOfDate(req.params.id, "rows promoted"); // #1599: no run of its own
      return res.status(200).json({ promoted: events.length });
    } catch (err) {
      return answerCaseFailure(res, err, req.params.id); // #3890
    }
  });
}
