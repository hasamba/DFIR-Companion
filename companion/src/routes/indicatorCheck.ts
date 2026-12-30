// Check a pasted indicator list against every row of a case (#4385). The analyst starts it; it calls
// no AI, promotes nothing and adds no IOC (the dashboard does both through their own routes, for the
// rows and values the analyst ticks).
//
//   POST /cases/:id/indicator-check/parse   what the list holds; reads and writes nothing
//   POST /cases/:id/indicator-check         start a check (202), one per case
//   GET  /cases/:id/indicator-check         progress, or the kept result
//   POST /cases/:id/indicator-check/cancel  stop the running check
//   GET  /cases/:id/indicator-check/rows    the matching rows of one value, 100 at a time

import type { Express, Request, Response } from "express";
import { z } from "zod";
import {
  IndicatorListRefused,
  MAX_LIST_BYTES,
  parseIndicatorList,
  type ParsedIndicatorList,
} from "../analysis/indicatorList.js";
import { fullyChecked, lossClauses, notFoundText } from "../analysis/indicatorCheckLosses.js";
import { resultOf, type CheckDeps } from "../analysis/indicatorCheckRun.js";
import type { IndicatorCheckRecord, IndicatorResult } from "../analysis/indicatorCheckStore.js";
import type { Staleness } from "../analysis/indicatorCheckStale.js";
import { isLabProduced } from "../analysis/labIntel.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import type { RouteContext } from "./context.js";
import { answerCaseFailure } from "./archiveFailure.js";
import { IndicatorCheckJobs, checkDeps } from "./indicatorCheckJob.js";

const ROWS_PAGE = 100;
const DESCRIPTION_SHOWN = 1_000;

const listSchema = z.object({ list: z.string().max(MAX_LIST_BYTES), author: z.string().max(200).optional() });
const rowsSchema = z.object({
  value: z.coerce.number().int().min(0),
  offset: z.coerce.number().int().min(0).default(0),
});

/** The parsed list, or null once the refusal is answered. */
function readList(
  req: Request,
  res: Response,
): { list: string; author: string; parsed: ParsedIndicatorList } | null {
  const body = listSchema.safeParse(req.body as unknown);
  if (!body.success) {
    res.status(400).json({ error: "send the list as text, at most 1 MB" });
    return null;
  }
  try {
    const { list, author } = body.data;
    return { list, author: author || "anonymous", parsed: parseIndicatorList(list) };
  } catch (err) {
    if (!(err instanceof IndicatorListRefused)) throw err;
    res.status(400).json({ error: err.message });
    return null;
  }
}

const EMPTY_TALLY = {
  rows: 0,
  occurrences: 0,
  forensicRows: 0,
  superOnlyRows: 0,
  labRows: 0,
  subdomainRows: 0,
  undatedRows: 0,
  aggregatedRows: 0,
  hosts: [],
  moreHosts: false,
  forensicIds: [],
  superIds: [],
};

function absentText(record: IndicatorCheckRecord, change: Staleness): string {
  const text = notFoundText(record.run, change.stale);
  return change.verifying ? `${text} Still checking whether the case changed since this check.` : text;
}

function resultView(record: IndicatorCheckRecord, index: number, change: Staleness) {
  const value = record.values[index];
  const result: IndicatorResult = record.results[index] ?? resultOf({ ...EMPTY_TALLY }, [], undefined);
  const { forensicIds, superIds, ...counts } = result;
  const absent = fullyChecked(record.run) ? "not-found" : "not-checked";
  const state = counts.rows > counts.labRows ? "found" : counts.rows > 0 ? "lab-only" : absent;
  const text = { found: "Found", "lab-only": "Seen only in lab (sandbox) rows" };
  return {
    index,
    value: value.value,
    type: value.type,
    ambiguous: value.ambiguous === true,
    state,
    text: state === "found" || state === "lab-only" ? text[state] : absentText(record, change),
    listedRows: forensicIds.length + superIds.length,
    ...counts,
  };
}

/** What the dashboard polls. While a check runs: progress only, so a poll stays small. */
async function view(jobs: IndicatorCheckJobs, deps: CheckDeps, caseId: string) {
  const live = jobs.get(caseId);
  if (live?.record.run.status === "running")
    return {
      run: {
        id: live.record.run.id,
        status: "running",
        at: live.record.run.at,
        rowsRead: live.rowsRead,
        rowsTotal: live.rowsTotal,
      },
    };
  const kept = live?.record ?? (await jobs.store.load(caseId));
  if (!kept) return { run: null };
  // A record still "running" with no run in this server is one the server never finished.
  const record: IndicatorCheckRecord =
    kept.run.status === "running" ? { ...kept, run: { ...kept.run, status: "interrupted" } } : kept;
  const change =
    record.run.status === "done" ? await jobs.changes.of(deps, caseId, record) : { stale: false };
  return {
    run: { ...record.run, saved: live ? live.saved : true },
    ...change,
    losses: lossClauses(record.run.losses),
    list: record.listText,
    unread: record.unread,
    unreadTotal: record.unreadTotal,
    results: record.values.map((_, i) => resultView(record, i, change)),
  };
}

function rowView(event: ForensicEvent, inForensic: boolean) {
  return {
    id: event.id,
    where: inForensic ? "forensic" : "super",
    lab: isLabProduced(event),
    timestamp: event.timestamp,
    asset: event.asset ?? "",
    severity: event.severity,
    description: event.description.slice(0, DESCRIPTION_SHOWN),
  };
}

/** The named rows in the given order, from whichever timeline holds each now. */
async function rowsById(deps: CheckDeps, caseId: string, ids: readonly string[]) {
  const forensic = await deps.stateStore.hasForensicEventIds(caseId, ids);
  const raw = ids.filter((id) => !forensic.has(id));
  const superRows = raw.length ? ((await deps.superTimelineStore?.getMany(caseId, raw)) ?? []) : [];
  const byId = new Map(superRows.map((e) => [e.id, e]));
  for (const id of forensic) {
    const page = await deps.stateStore.queryForensicTimeline(caseId, { entityId: id, limit: 1 });
    if (page.entities[0]) byId.set(id, page.entities[0]);
  }
  return ids.flatMap((id) => {
    const event = byId.get(id);
    return event ? [rowView(event, forensic.has(id))] : [];
  });
}

async function answerRows(jobs: IndicatorCheckJobs, deps: CheckDeps, req: Request, res: Response) {
  const query = rowsSchema.safeParse(req.query);
  if (!query.success) return res.status(400).json({ error: "value is required" });
  const caseId = req.params.id;
  const record = jobs.get(caseId)?.record ?? (await jobs.store.load(caseId));
  const result = record?.results[query.data.value];
  if (!result) return res.status(404).json({ error: "no result for that value" });
  const ids = [...result.forensicIds, ...result.superIds];
  const page = ids.slice(query.data.offset, query.data.offset + ROWS_PAGE);
  return res.status(200).json({
    runId: record.run.id,
    total: result.rows,
    listed: ids.length,
    offset: query.data.offset,
    rows: await rowsById(deps, caseId, page),
  });
}

type Handler = (deps: CheckDeps, req: Request, res: Response) => unknown;

export function registerIndicatorCheckRoutes(app: Express, ctx: RouteContext): void {
  const jobs = new IndicatorCheckJobs(ctx);
  const route =
    (handler: Handler) =>
    async (req: Request, res: Response): Promise<void> => {
      const deps = checkDeps(ctx);
      if (!deps) return void res.status(501).json({ error: "indexed state store is not configured" });
      try {
        await handler(deps, req, res);
      } catch (err) {
        answerCaseFailure(res, err, req.params.id);
      }
    };

  // Ahead of the two routes it guards, which is why routeRegistry registers this module before them.
  app.use(["/cases/:id/iocs", "/cases/:id/super-timeline/promote"], jobs.refuseOldRun);
  app.post(
    "/cases/:id/indicator-check/parse",
    route((_deps, req, res) => {
      const read = readList(req, res);
      if (read) res.status(200).json(read.parsed);
    }),
  );
  app.post(
    "/cases/:id/indicator-check",
    route((deps, req, res) => {
      const read = readList(req, res);
      if (!read) return;
      if (!read.parsed.values.length)
        return res.status(400).json({ error: "no indicator was recognised in the list" });
      if (!jobs.start(deps, req.params.id, read))
        return res.status(409).json({ error: "a check of this case is already running" });
      return res.status(202).json({ values: read.parsed.values.length });
    }),
  );
  app.get(
    "/cases/:id/indicator-check",
    route(async (deps, req, res) => res.status(200).json(await view(jobs, deps, req.params.id))),
  );
  app.post(
    "/cases/:id/indicator-check/cancel",
    route(async (_deps, req, res) => {
      if (!(await jobs.cancel(req.params.id))) return res.status(404).json({ error: "no check is running" });
      return res.status(202).json({ cancelled: true });
    }),
  );
  app.get(
    "/cases/:id/indicator-check/rows",
    route((deps, req, res) => answerRows(jobs, deps, req, res)),
  );
}
