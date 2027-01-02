import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { mkdir } from "node:fs/promises";
import { atomicWrite } from "../storage/atomicWrite.js";
import { CaseFileRefusedError, readCaseFile } from "../storage/caseFileRead.js";
import { join } from "node:path";
import { injectPrintTrigger } from "../reports/html.js";
import { DocxReportTooLargeError } from "../reports/docx.js";
import { ReportMetaStale } from "../reports/reportMeta.js";
import { logActivity } from "../analysis/activityLog.js";
import { logEvidenceSafety } from "./evidenceSafetyLog.js";
import { answerArchiveFailure } from "./archiveFailure.js";
import { milestoneEvent } from "../analysis/notifications.js";
import { registerIrisImportRoute } from "./importIris.js";
import { defaultIrisCaseName } from "../integrations/iris/irisExportStore.js";
import { buildCustodyManifest, CUSTODY_MANIFEST_FILENAME } from "../analysis/custodyManifest.js";
import { attachmentContentDisposition } from "../analysis/caseExportArchive.js";
import type { RouteContext } from "./context.js";
import { isPlainObject } from "./bodyShape.js";
import { assertSafeStoreId, UnsafeStoreIdError } from "../storage/safeStoreId.js";
import { withNonce } from "../http/securityHeaders.js";

/**
 * Report generation / export / DFIR-IRIS + ClickUp domain: turning the synthesized case into
 * deliverables and shipping it to external systems. Pure structural move out of createApp (see
 * routes/system.ts for the conventions) — no handler logic changed. Groups:
 *   - report (POST generate / GET report/:file / GET report.docx) — (re)generate the Markdown+HTML
 *     report, serve the generated Markdown/HTML files (with the print-to-PDF trigger), and build the
 *     Word (.docx) attachment on demand.
 *   - export/stix (GET) — a STIX 2.1 bundle for the case, generated on demand.
 *   - report-meta (GET/PUT) — human-authored title-page / distribution / BIA / glossary metadata.
 *   - report-template (GET/PUT) — the PER-CASE selection of which global report template renders the
 *     report (the global report-template CRUD lives in routes/templatesViews.ts).
 *   - iris (GET status / POST reconnect / GET cases) — DFIR-IRIS integration status, runtime
 *     reconnect (re-read .env + rebuild the client), and the remote case picker.
 *   - iris-export (GET) — the IRIS case name a push would use right now (prefill for the push modal).
 *   - iris-import (POST) — routes/importIris.ts, registered here to keep the route order.
 *   - clickup-export (GET) — the last ClickUp export pointer (saved list id) for the modal prefill.
 *
 * BOUNDARY: the integration PUSH routes (/cases/:id/push/{iris,clickup,timesketch,misp,notion}) and
 * their per-integration /{clickup,misp,notion,timesketch}/status endpoints STAY in createApp — they
 * belong to their own integration surfaces (mirrors routes/pushNotify.ts leaving the integration
 * pushes behind). The whole-case encrypted archive (/cases/:id/export/encrypted +
 * /cases/import/encrypted) and /cases/:id/export/ioc-blocklist are NOT here (case-lifecycle /
 * un-enumerated export siblings — left for their owning domains). /cases/:id/export/redacted lives
 * in routes/anonymization.ts; the presentation / mobile-summary / executive-summary generators live
 * in routes/aiSynthesis.ts.
 *
 * Shared surface — reuses already-graduated ctx members plus three graduated for this domain:
 *   - store, options — stable ctx surface.
 *   - dispatchNotify — GRADUATED for this domain (see context.ts): the POST /cases/:id/report route
 *     fires the "Report generated" milestone through it. It's a stable const arrow in createApp
 *     (also used by create-case + the drop-import path, which stay), so it was graduated, not moved.
 *   - serverClients — the IRIS client comes from the case's server set (the case-less IRIS routes
 *     use the default set). Resolved inside each handler, so a set edit applies on the next request.
 */
export function registerReportsExportRoutes(app: Express, ctx: RouteContext): void {
  const { store, options, dispatchNotify, instanceSecret } = ctx;

  app.post("/cases/:id/report", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const paths = await options.reportWriter.writeAll(req.params.id);
      // The report is the court-facing deliverable, so the signed custody manifest is written
      // beside it — a report whose evidence provenance cannot be checked is the gap #231 exists to
      // close. Written after the report so a failed generation leaves no manifest claiming one.
      if (options.custodyStore) {
        const manifest = await buildCustodyManifest(
          store,
          options.custodyStore,
          req.params.id,
          instanceSecret,
        );
        const manifestPath = join(store.reportsDir(req.params.id), CUSTODY_MANIFEST_FILENAME);
        await store.withCaseWrite(manifestPath, async () => {
          await mkdir(store.reportsDir(req.params.id), { recursive: true });
          // Temp + rename: a crash mid-write must not leave a truncated signed manifest (#3181).
          await atomicWrite(manifestPath, JSON.stringify(manifest, null, 2));
        });
      }
      dispatchNotify(
        milestoneEvent(
          req.params.id,
          "Report generated",
          ["The case report (Markdown + HTML) was (re)generated."],
          new Date().toISOString(),
        ),
      );
      // Awaited: a report is the one thing a closed case still takes, and its line must be in the log
      // before the answer, not some time after it.
      await logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "export",
        action: "report-generated",
        detail: "report (Markdown + HTML) regenerated",
      });
      // The export still ships with its findings (#1006): the warning is in the document, on the
      // activity log, and in this response for the dashboard's status line.
      await logEvidenceSafety(options, req.params.id, "html", paths.evidenceSafety ?? []);
      return res.status(200).json(paths);
    } catch (err) {
      return answerArchiveFailure(res, err); // #2794: a damaged state file is a named 409
    }
  });

  // Serve a generated report file for viewing or download (export as Markdown or HTML).
  // Only the known report artifacts are served; `?download=1` forces a save dialog, and
  // `?print=1` (HTML only) injects a print trigger so the browser opens its print dialog —
  // the zero-dependency "Save as PDF" export. The on-disk file is never modified.
  app.get("/cases/:id/report/:file", async (req: Request, res: Response) => {
    const types: Record<string, string> = {
      "report.md": "text/markdown; charset=utf-8",
      "report.html": "text/html; charset=utf-8",
    };
    const file = req.params.file;
    if (!Object.prototype.hasOwnProperty.call(types, file)) {
      return res.status(400).json({ error: "unknown report file" });
    }
    try {
      // Read from one judged handle (#1846): report.md/.html are server-written, but anyone who can
      // write in the case folder could swap the name for a link to another case's file.
      const buf = await readCaseFile(
        { casesRoot: store.casesRoot, caseDir: store.caseDir(req.params.id) },
        join(store.reportsDir(req.params.id), file),
      );
      res.type(types[file]);
      const download = req.query.download !== undefined;
      if (download) {
        res.setHeader("Content-Disposition", `attachment; filename="${file}"`);
      }
      res.setHeader("Cache-Control", "private, no-cache");
      // PDF export: an opened-in-browser HTML report that auto-triggers the print dialog.
      // Mutually exclusive with download — the saved PDF must come from the print dialog, not a file.
      if (file === "report.html" && req.query.print !== undefined && !download) {
        const printable = injectPrintTrigger(buf.toString("utf8"));
        return res.send(withNonce(printable, String(res.locals.cspNonce ?? "")));
      }
      if (file === "report.html" && !download) {
        return res.send(withNonce(buf.toString("utf8"), String(res.locals.cspNonce ?? "")));
      }
      return res.send(buf);
    } catch (err) {
      if (err instanceof CaseFileRefusedError) {
        return res
          .status(403)
          .json({ error: `${err.kind} detected at "${file}" — refusing to serve (security)` });
      }
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return res.status(404).json({ error: "report not generated yet — POST /cases/:id/report first" });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Export the incident report as a Word (.docx) attachment, generated on demand from the
  // current state (same scope/legitimate filtering as the report). Not persisted on disk —
  // the binary is built fresh per request so it doesn't churn the cases/ folder.
  app.get("/cases/:id/report.docx", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const signal = requestAbortSignal(res);
      const { buffer: buf, evidenceSafety } = await options.reportWriter.docx(req.params.id, signal);
      if (clientGone(res)) return; // #2119
      await logEvidenceSafety(options, req.params.id, "docx", evidenceSafety);
      res.type("application/vnd.openxmlformats-officedocument.wordprocessingml.document");
      res.setHeader("Content-Disposition", attachmentContentDisposition(`report-${req.params.id}.docx`));
      res.setHeader("Cache-Control", "private, no-cache");
      return res.send(buf);
    } catch (err) {
      if (clientGone(res)) return undefined;
      const status = err instanceof DocxReportTooLargeError ? 413 : 500; // #3633
      return res.status(status).json({ error: (err as Error).message });
    }
  });

  // Export a STIX 2.1 bundle (JSON) for the case, generated on demand from the current state
  // (same scope/legitimate filtering as the report). Drops straight into any TIP that ingests
  // STIX — OpenCTI, MISP, Anomali, ThreatConnect — making the case portable without lock-in.
  app.get("/cases/:id/export/stix", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const bundle = await options.reportWriter.stixBundle(req.params.id, requestAbortSignal(res));
      if (clientGone(res)) return; // #1915: no bundle serialised for a client that left
      res.type("application/json; charset=utf-8");
      res.setHeader("Content-Disposition", attachmentContentDisposition(`stix-bundle-${req.params.id}.json`));
      res.setHeader("Cache-Control", "private, no-cache");
      return res.send(JSON.stringify(bundle, null, 2));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Human-authored report metadata (title page, distribution, BIA, limitations, glossary,
  // recommendations…). GET returns the stored values (or defaults); PUT replaces them with a
  // normalized payload. These merge into report.md alongside the auto-derived sections.
  app.get("/cases/:id/report-meta", async (req: Request, res: Response) => {
    if (!options.reportMetaStore) return res.status(501).json({ error: "report metadata not configured" });
    try {
      return res.status(200).json(await options.reportMetaStore.load(req.params.id));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.put("/cases/:id/report-meta", async (req: Request, res: Response) => {
    if (!options.reportMetaStore) return res.status(501).json({ error: "report metadata not configured" });
    // #3841: a non-object body normalizes to an empty record — refuse it rather than wipe the details.
    if (!isPlainObject(req.body)) return res.status(400).json({ error: "body must be a JSON object" });
    try {
      const base = typeof req.body?.baseUpdatedAt === "string" ? req.body.baseUpdatedAt : undefined;
      return res.status(200).json(await options.reportMetaStore.save(req.params.id, req.body, base));
    } catch (err) {
      return res.status(err instanceof ReportMetaStale ? 409 : 500).json({ error: (err as Error).message });
    }
  });

  // Per-case selection of which report template renders the report. GET returns { templateId }
  // (default "standard"); PUT sets it and re-broadcasts so other dashboards refresh.
  app.get("/cases/:id/report-template", async (req: Request, res: Response) => {
    if (!options.reportTemplateControlStore)
      return res.status(501).json({ error: "report templates not configured" });
    try {
      return res.status(200).json(await options.reportTemplateControlStore.load(req.params.id));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.put("/cases/:id/report-template", async (req: Request, res: Response) => {
    if (!options.reportTemplateControlStore)
      return res.status(501).json({ error: "report templates not configured" });
    const templateId = typeof req.body?.templateId === "string" ? req.body.templateId : undefined;
    try {
      // A saved id the template store refuses would fail every later report of the case.
      if (templateId?.trim()) assertSafeStoreId(templateId);
      const saved = await options.reportTemplateControlStore.set(req.params.id, { templateId });
      options.onReportTemplate?.(req.params.id);
      return res.status(200).json(saved);
    } catch (err) {
      if (err instanceof UnsafeStoreIdError)
        return res.status(400).json({ error: "templateId is not a valid template id" });
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Whether a DFIR-IRIS push/import target is configured in the DEFAULT server set (so the dashboard
  // can show/hide the buttons). The per-case routes resolve the case's own set.
  app.get("/iris/status", (_req: Request, res: Response) => {
    const d = ctx.serverClients.forDefault();
    res.status(200).json({
      configured: d.ok && !!d.servers.iris,
      baseUrl: d.ok ? d.servers.irisPush?.baseUrl : undefined,
    });
  });

  // Drop the cached clients and ping IRIS through the default set. Lets the analyst connect after
  // editing a set — or after IRIS comes back online — without a restart. Always 200; the body says
  // whether it's configured and reachable.
  app.post("/iris/reconnect", async (_req: Request, res: Response) => {
    try {
      ctx.serverClients.invalidate();
      const d = ctx.serverClients.forDefault();
      const client = d.ok ? d.servers.iris : undefined;
      if (!d.ok || !client)
        return res.status(200).json({
          configured: false,
          ok: false,
          error: d.ok ? "IRIS is not set up in the default server set" : d.error,
        });
      const baseUrl = d.servers.irisPush?.baseUrl;
      try {
        await client.ping();
        return res.status(200).json({ configured: true, ok: true, baseUrl });
      } catch (err) {
        return res.status(200).json({ configured: true, ok: false, baseUrl, error: (err as Error).message });
      }
    } catch (err) {
      return res.status(500).json({ configured: false, ok: false, error: (err as Error).message });
    }
  });

  // List the cases on the default set's DFIR-IRIS instance — powers the "Import from IRIS" picker
  // (issue #88). 501 when not configured. Errors map to 502 (the remote IRIS is unreachable).
  app.get("/iris/cases", async (_req: Request, res: Response) => {
    const d = ctx.serverClients.forDefault();
    if (!d.ok) return res.status(d.status).json({ error: d.error });
    const irisClient = d.servers.iris;
    if (!irisClient)
      return res.status(501).json({ error: "DFIR-IRIS not configured (add IRIS to the default server set)" });
    try {
      const cases = await irisClient.listCases();
      return res.status(200).json({ cases });
    } catch (err) {
      return res.status(502).json({ error: (err as Error).message });
    }
  });

  // The IRIS case name a push would use right now (saved override, or the computed default) —
  // lets the dashboard prefill the "Push to DFIR-IRIS" case-name field.
  app.get("/cases/:id/iris-export", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    // Local only: the saved override and the case's own name. No IRIS call and no server set needed,
    // so it answers whether or not the case's set has an IRIS (US-135, #2294).
    if (!options.irisExportStore) return res.status(501).json({ error: "DFIR-IRIS not configured" });
    try {
      const saved = await options.irisExportStore.load(caseId);
      const caseMeta = await store.getCaseMeta(caseId).catch(() => null);
      return res
        .status(200)
        .json({ caseName: saved.caseName, defaultCaseName: defaultIrisCaseName(caseId, caseMeta?.name) });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  registerIrisImportRoute(app, ctx);

  // The last ClickUp export pointer (saved list id) so the modal can prefill it.
  app.get("/cases/:id/clickup-export", async (req: Request, res: Response) => {
    if (!options.clickupExportStore) return res.status(501).json({ error: "ClickUp not configured" });
    try {
      return res.status(200).json(await options.clickupExportStore.load(req.params.id));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
