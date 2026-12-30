// GET /cases/:id/super-timeline.csv?columns=a,b&<the page's filter params> (#4389): the rows the
// current filters match, in time order, streamed a batch at a time. Never the column sort: a sorted
// read by offset would be quadratic over a large store.
import { once } from "node:events";
import type { Express, Request, Response } from "express";
import { SuperTimelineChangedError, tagTableLabels } from "../analysis/superTimeline.js";
import { parseColumnIds } from "../analysis/timelineColumns.js";
import { columnCsvHeader, columnCsvLine } from "../reports/columnCsv.js";
import { requestAbortSignal } from "../http/requestAbort.js";
import { eventTagLabelMap, superFilterParams } from "./superTimelineQueryParams.js";
import { answerCaseFailure } from "./archiveFailure.js";
import type { RouteContext } from "./context.js";

export function registerTimelineColumnCsvRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;
  app.get("/cases/:id/super-timeline.csv", async (req: Request, res: Response) => {
    const store = options.superTimelineStore;
    if (!store) return res.status(501).json({ error: "super-timeline not configured" });
    const ids = parseColumnIds(String(req.query.columns ?? ""));
    if (!ids) return res.status(400).json({ error: "columns must name timeline columns" });
    try {
      const tagsStore = options.tagsStore;
      const labels = tagsStore ? tagTableLabels(() => eventTagLabelMap(tagsStore, req.params.id)) : undefined;
      const query = { ...superFilterParams(req.query), signal: requestAbortSignal(res) };
      res.type("text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", 'attachment; filename="super-timeline-columns.csv"');
      res.setHeader("Cache-Control", "private, no-cache");
      let pending = columnCsvHeader(ids);
      for await (const event of store.matching(req.params.id, query, labels)) {
        pending += columnCsvLine(event, ids);
        if (pending.length < 65_536) continue;
        if (!res.write(pending)) {
          if (res.destroyed) return;
          await once(res, "drain");
        }
        pending = "";
      }
      return res.end(pending);
    } catch (err) {
      if (res.headersSent) return res.destroy(err as Error);
      // #3890: the failure is a JSON answer, not a .csv download.
      res.removeHeader("Content-Disposition");
      res.removeHeader("Content-Type");
      if (err instanceof SuperTimelineChangedError) return res.status(409).json({ error: err.message });
      return answerCaseFailure(res, err, req.params.id);
    }
  });
}
