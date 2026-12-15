/**
 * #3644: refuse a Word export that is certainly too large BEFORE the heavy-read gate reserves memory
 * for it, and before the report is loaded and rendered. Without this, the size check (#3633) ran
 * only after the full load and render, and on a host that could not fit the gate's full-estimate
 * reservation the analyst got the generic busy 503, never the 413 that names the other formats.
 *
 * The preflight knows a LOWER BOUND on the report's content lines, never the exact count: the
 * timeline section writes one table row per filtered forensic event. With no scope window set, the
 * filtered rows are at least the case's indexed forensic rows minus the rows the false-positive
 * markers remove (clock-skew alignment maps rows and never drops them). Duplicate ids survive
 * storage, so that is a count of ROWS, matched with the report filter's own normalisation, never a
 * count of marked ids (one marker can remove many rows). With a scope window, alignment
 * moves times before the window applies, so no cheap count is safe: the full path decides.
 *
 * MUST be mounted before the heavy-read gate (composition/routeRegistry.ts). It reads no
 * super-timeline and no whole case. Any failure of the preflight lets the export through.
 */
import type { Express, NextFunction, Request, RequestHandler, Response } from "express";
import type { RouteContext } from "../routes/context.js";
import { DOCX_MAX_REPORT_LINES, DocxReportTooLargeError } from "../reports/docx.js";
import { defaultReportTemplate, isReportSectionEnabled } from "../reports/reportTemplate.js";
import { hasScope, ScopeStore } from "../analysis/scope.js";
import { FalsePositiveStore, falsePositiveEventIds } from "../analysis/falsePositive.js";
import type { ForensicOutline } from "../analysis/forensicRows.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { ReportTemplateStore } from "../reports/reportTemplateStore.js";
import type { ReportTemplateControlStore } from "../reports/reportTemplateControl.js";

export interface DocxPreflightDeps {
  /** Whether the case's report template renders the timeline section. */
  timelineEnabled(caseId: string): Promise<boolean>;
  /** Whether the case has an investigation scope window set. */
  hasScopeWindow(caseId: string): Promise<boolean>;
  /** The case's forensic rows, from the index (the count the heavy-read gate uses). */
  countEvents(caseId: string): Promise<number>;
  /** How many forensic rows the report's false-positive filter removes (duplicate ids each count). */
  falsePositiveRowCount(caseId: string): Promise<number>;
}

/** The refusal when the case is certainly too large for a Word export, else null (also on any error). */
export async function docxPreflightRefusal(
  caseId: string,
  deps: DocxPreflightDeps,
): Promise<DocxReportTooLargeError | null> {
  try {
    if (!(await deps.timelineEnabled(caseId))) return null;
    if (await deps.hasScopeWindow(caseId)) return null;
    const total = await deps.countEvents(caseId);
    if (total <= DOCX_MAX_REPORT_LINES) return null; // under the limit anyway: no false-positive read
    const bound = total - (await deps.falsePositiveRowCount(caseId));
    return bound > DOCX_MAX_REPORT_LINES ? new DocxReportTooLargeError(bound, true) : null;
  } catch (err) {
    getServerLogger().warn(`docx preflight skipped for a case: ${(err as Error).message}`);
    return null;
  }
}

/** Middleware for `/cases/:id/report.docx`: answers 413 `{ error }` when the preflight refuses. */
export function createDocxPreflight(deps: DocxPreflightDeps | null): RequestHandler {
  return function docxPreflight(req: Request, res: Response, next: NextFunction): void {
    if (!deps) return next();
    if (req.method !== "GET" && req.method !== "HEAD") return next();
    if (req.path !== "/" && req.path !== "") return next();
    void docxPreflightRefusal(req.params.id, deps).then((refusal) => {
      if (!refusal) return next();
      res.status(413).json({ error: refusal.message });
    });
  };
}

export interface DocxPreflightSources {
  store: CaseStore;
  stateStore: Pick<StateStore, "queryForensicTimeline" | "forensicOutline">;
  reportTemplateStore?: Pick<ReportTemplateStore, "get">;
  reportTemplateControlStore?: Pick<ReportTemplateControlStore, "load">;
}

/** The preflight's reads, from the case's stores. Exported so tests pin the production bound. */
export function docxPreflightDeps(src: DocxPreflightSources): DocxPreflightDeps {
  const { stateStore, reportTemplateStore, reportTemplateControlStore } = src;
  const scope = new ScopeStore(src.store);
  const falsePositives = new FalsePositiveStore(src.store);
  return {
    // The same template choice as ReportWriter.loadTemplate.
    timelineEnabled: async (caseId) => {
      if (!reportTemplateStore || !reportTemplateControlStore)
        return isReportSectionEnabled(defaultReportTemplate(), "timeline");
      const { templateId } = await reportTemplateControlStore.load(caseId);
      const template = (await reportTemplateStore.get(templateId)) ?? defaultReportTemplate();
      return isReportSectionEnabled(template, "timeline");
    },
    hasScopeWindow: async (caseId) => hasScope(await scope.load(caseId)),
    countEvents: async (caseId) =>
      (await stateStore.queryForensicTimeline(caseId, { limit: 1, includeTotal: true })).total,
    falsePositiveRowCount: async (caseId) => {
      const ids = falsePositiveEventIds(await falsePositives.load(caseId));
      return ids.size ? markedRowCount(await stateStore.forensicOutline(caseId, false), ids) : 0;
    },
  };
}

/**
 * The stored rows whose id the report's false-positive filter drops: the same trim + lower-case as
 * filterFalsePositiveEvents. The outline read is ids only, no payloads; a row stored without an id
 * reads as "" here, which only an empty marker ref matches.
 */
function markedRowCount(outline: ForensicOutline, ids: ReadonlySet<string>): number {
  let n = 0;
  for (const id of outline.ids) if (ids.has((id ?? "").trim().toLowerCase())) n++;
  return n;
}

/** Mounts the preflight on `/cases/:id/report.docx`. Without a state store it lets every request through. */
export function mountDocxPreflight(app: Express, ctx: RouteContext): void {
  const { stateStore, reportTemplateStore, reportTemplateControlStore } = ctx.options;
  const deps = stateStore
    ? docxPreflightDeps({ store: ctx.store, stateStore, reportTemplateStore, reportTemplateControlStore })
    : null;
  app.use("/cases/:id/report.docx", createDocxPreflight(deps));
}
