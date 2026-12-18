import type { Express, Request, Response } from "express";
import { join } from "node:path";
import { ZodError } from "zod";
import { ingestCapture, CaseNotFoundError, InvalidImageError } from "../ingest/captureIngest.js";
import { searchOcrIndex, isOcrSearchEnabled } from "../analysis/ocrSearch.js";
import { isValidCaseId } from "../storage/caseStore.js";
import { detectImageFormat } from "../ingest/imageFormat.js";
import { CaseFileRefusedError, readCaseFile } from "../storage/caseFileRead.js";
import { checkCaseWriteCredential, sendCaseWriteRefusal } from "../analysis/caseWriteCredential.js";
import type { RouteContext } from "./context.js";
import { runInCaseScope } from "../storage/caseIncarnation.js";
import { AuditLogNeedsRepairError } from "../storage/auditLogNeedsRepairError.js";

// Content type for an evidence file served back to the dashboard. CSVs/text are
// served as text/plain so a click opens them in a tab rather than downloading.
function evidenceContentType(file: string): string {
  const ext = file.slice(file.lastIndexOf(".")).toLowerCase();
  switch (ext) {
    case ".webp":
      return "image/webp";
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".gif":
      return "image/gif";
    case ".csv":
    case ".log":
    case ".txt":
      return "text/plain; charset=utf-8";
    case ".json":
      return "application/json; charset=utf-8";
    default:
      return "application/octet-stream";
  }
}

/**
 * Capture / evidence / OCR routes: browser-extension screenshot ingest (/captures,
 * /cases/:id/captures/*), evidence file serving, and OCR full-text search.
 *
 * Pure structural move out of createApp (see routes/system.ts for the conventions). The heavy
 * capture→analyze→synthesize machinery (buffers, flush, getControl, the OCR index worker) stays
 * in createApp because the drop-watch ingest path and the AI-control routes share it; this module
 * reaches it through the RouteContext members it was graduated onto (captureBuffers(), flush,
 * getControl, indexCaptureText). Call live accessors (ctx.captureBuffers()) INSIDE the handler.
 */
export function registerCaptureRoutes(app: Express, ctx: RouteContext): void {
  const { store, options, serverLogger, hasAiProvider, getControl, flush, indexCaptureText } = ctx;

  // Buffer window size + which triggers force an early flush — mirrors the createApp constants
  // (re-derived from the same option so the two ingest paths stay in lockstep).
  const windowSize = options.windowSize ?? 4;
  const SIGNIFICANT = new Set(["navigation", "tab_switch"]);

  // Most-recent capture across ALL cases (in-memory; resets on restart). Powers the dashboard's
  // check-on-connect for the cross-case capture warning.
  let lastCapture: { caseId: string; at: number } | null = null;

  // How many captures have been recorded for a case (counts the audit-log lines). Duplicate frames
  // (isDuplicate) are counted ON PURPOSE (#2262): every one is saved to screenshots/ as evidence and
  // logged, and the only caller — the dashboard's "Screenshots: N" header — shows how many
  // screenshots the case holds, not how many were analyzed.
  // #3194: the dashboard polls this every 5 s per tab, so it reads through the store's cached log
  // tail (a stat + 4 KB tail check; a full re-read only after an append or every 30 s) instead of
  // re-reading the whole log. Its line count skips blank lines, as the old filter did.
  app.get("/cases/:id/captures/count", async (req: Request, res: Response) => {
    try {
      const path = store.capturesLogPath(req.params.id);
      const { lineCount } = await store.auditLogTail(req.params.id, path);
      return res.status(200).json({ count: lineCount });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return res.status(200).json({ count: 0 });
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // The most-recent capture across ALL cases (in-memory; resets on restart) + its age in ms.
  // A freshly-connected dashboard checks this to warn when screenshots are landing on a different
  // case than the one it's viewing — catching the mismatch even without a live capture event.
  app.get("/captures/recent", (req: Request, res: Response) => {
    if (!lastCapture) return res.status(200).json({ caseId: null });
    if (options.teamAuth && !options.teamAuth.canReadCase(req, lastCapture.caseId)) {
      return res.status(200).json({ caseId: null });
    }
    return res.status(200).json({ caseId: lastCapture.caseId, ageMs: Date.now() - lastCapture.at });
  });

  // #1855: the case id rides in the body, so this route is outside the /cases/:id gate's scope. The
  // capture is work of the incarnation that exists when the request arrives — captured before the
  // first await, so a delete + re-create during the password check or the queue cannot adopt it.
  app.post("/captures", (req: Request, res: Response) => {
    const bodyCaseId = typeof req.body?.caseId === "string" ? req.body.caseId.trim() : "";
    return runInCaseScope(store.casesRoot, bodyCaseId, () => postCapture(req, res));
  });

  // #2252: a corrupted capture-log line blocks numbering for the case (fail-closed, never skipped).
  // 409 + code tells the extension to keep the capture queued instead of dropping it, and the AI
  // status line tells an analyst on the dashboard which line to fix — without the extension open.
  const refuseUntilLogRepaired = (res: Response, err: AuditLogNeedsRepairError) => {
    serverLogger.warn(err.message, { caseId: err.caseId });
    options.onAiStatus?.(err.caseId, {
      status: "error",
      at: new Date().toISOString(),
      detail: `${err.kind} log needs repair — line ${err.lineNumber} of ${err.logFile} is corrupted; new captures are refused (the extension keeps them queued) until it is fixed`,
    });
    return res.status(409).json({ error: err.message, code: err.code });
  };

  const postCapture = async (req: Request, res: Response) => {
    try {
      const rawCaseId = typeof req.body?.caseId === "string" ? req.body.caseId.trim() : "";
      if (rawCaseId && !isValidCaseId(rawCaseId)) {
        return res.status(400).json({ error: "invalid caseId" });
      }
      if (rawCaseId) {
        const caseMeta = await store.getCaseMeta(rawCaseId).catch(() => null);
        if (caseMeta?.status === "closed" || caseMeta?.status === "archived") {
          const action = caseMeta.status === "archived" ? "restore it" : "reopen it";
          return res.status(423).json({
            error: `Case "${rawCaseId}" is ${caseMeta.status} — ${action} before adding screenshots`,
          });
        }
        // Case-password gate: the unlock cookie (dashboard) OR the case password in the body (the
        // browser extension, which keeps it in session memory once the analyst types it in the
        // popup). One shared check with the case-lock gate's /import, one shared lockout counter
        // with /unlock — see caseWriteCredential.ts. Stops a third party injecting screenshots.
        if (caseMeta?.password) {
          const decision = await checkCaseWriteCredential({
            caseId: rawCaseId,
            stored: caseMeta.password,
            cookieHeader: req.headers.cookie,
            bodyPassword: req.body?.casePassword,
            secret: ctx.instanceSecret,
            clientIp: req.ip,
          });
          if (!decision.ok) return sendCaseWriteRefusal(res, decision);
        }
      }
      const ingested = await ingestCapture(store, req.body);
      // A re-send of a screenshot already stored (#2397): answer with the stored record and do
      // nothing else — it was broadcast, indexed and queued for analysis when it first landed, and
      // analysis owed for a capture that persisted but was never buffered is re-derived from
      // captures.jsonl (#2248). No re-evaluated analyzed/reason: that would misstate the original.
      if (ingested.replayed) {
        serverLogger.debug(`screenshot re-sent seq=${ingested.sequenceNumber} — already stored`, {
          caseId: ingested.caseId,
        });
        return res.status(201).json(ingested);
      }
      const metadata = ingested;
      // Pre-evaluate the analysis condition before responding so the dashboard knows whether
      // this capture will produce timeline events (mirrors the analyzed/reason pattern on /import).
      const willAnalyze =
        !metadata.isDuplicate &&
        Boolean(options.pipeline) &&
        hasAiProvider() &&
        (await getControl(metadata.caseId)).enabled;
      res
        .status(201)
        .json(
          !metadata.isDuplicate && !willAnalyze
            ? { ...metadata, analyzed: false, reason: "ai-off" as const }
            : metadata,
        );
      serverLogger.debug(
        `screenshot captured seq=${metadata.sequenceNumber} trigger=${metadata.triggerType} ` +
          `file=${metadata.screenshotFile || "(none)"}${metadata.isDuplicate ? " (duplicate — not analyzed)" : ""}`,
        { caseId: metadata.caseId },
      );
      // Cross-case signal: lets a dashboard warn when captures arrive for a case it isn't viewing
      // (live, via the WS broadcast) or detect it on connect (via /captures/recent).
      lastCapture = { caseId: metadata.caseId, at: Date.now() };
      options.onCapture?.(metadata.caseId);
      // Background OCR full-text index (#176) — independent of AI analysis (it's local + free),
      // so it runs whenever OCR search is enabled, not gated on the AI provider.
      indexCaptureText(metadata);
      // Evidence is always stored; AI analysis only runs when enabled for the case.
      if (willAnalyze) {
        const buffers = ctx.captureBuffers();
        const buf = buffers.get(metadata.caseId) ?? [];
        buf.push(metadata);
        buffers.set(metadata.caseId, buf);
        if (buf.length >= windowSize || SIGNIFICANT.has(metadata.triggerType)) {
          void flush(metadata.caseId);
        }
      }
      return;
    } catch (err) {
      if (err instanceof ZodError)
        return res.status(400).json({ error: "invalid payload", details: err.issues });
      if (err instanceof InvalidImageError) return res.status(400).json({ error: err.message });
      if (err instanceof CaseNotFoundError) {
        return res
          .status(404)
          .json({ error: `case ${err.caseId} does not exist — create it in the dashboard first` });
      }
      if (err instanceof AuditLogNeedsRepairError) return refuseUntilLogRepaired(res, err);
      return res.status(500).json({ error: (err as Error).message });
    }
  };

  // Serve a piece of evidence (a screenshot or an imported CSV) by filename so the
  // dashboard can link findings/events straight to the artifact they came from.
  // Strictly sandboxed: only a bare filename within the case's screenshots/ or
  // imports/ dir is allowed (no path separators, no "..").
  app.get("/cases/:id/evidence/:file", async (req: Request, res: Response) => {
    const file = req.params.file;
    // 255 = NAME_MAX: a longer name can name no file, and must not reach the fs as ENAMETOOLONG (#3794).
    if (!/^[A-Za-z0-9._-]{1,255}$/.test(file) || file.includes("..")) {
      return res.status(400).json({ error: "invalid evidence filename" });
    }
    // Resolve the case folder ONCE (#2145): candidates and scope looked it up separately, so an
    // archive move between the two put them in different folders and the read answered a false 403.
    const dir = store.caseDir(req.params.id);
    const candidates = [join(dir, "screenshots", file), join(dir, "imports", file)];
    const scope = { casesRoot: store.casesRoot, caseDir: dir };
    for (const path of candidates) {
      try {
        // The check and the read are ONE operation on ONE descriptor (storage/caseFileRead.ts). The
        // filename above is a safe path component, but the FILE it names is whatever is in the case
        // directory right now: a plain readFile follows a symlink planted there — at the file (#818)
        // or at the folder above it (#1846) — and serves another case's file or a host file as this
        // case's evidence. The same open refuses a FIFO instead of hanging the request.
        const buf = await readCaseFile(scope, path);
        // Bytes first, name second. The extension map below is right for imports (csv/json/log),
        // but a screenshot written before ingest preserved the source format carries a ".webp"
        // suffix over PNG/JPEG/GIF bytes, and serving those as image/webp is how the browser gets
        // told something untrue about the evidence (#425). Only the four image magic numbers are
        // sniffed, so nothing textual can be re-typed by its content.
        res.type(detectImageFormat(buf)?.mimeType ?? evidenceContentType(file));
        res.setHeader("Cache-Control", "private, max-age=300");
        return res.send(buf);
      } catch (err) {
        if (err instanceof CaseFileRefusedError) {
          // Named by the filename the client asked for, not the on-disk path the error carries.
          return res
            .status(403)
            .json({ error: `${err.kind} detected at "${file}" — refusing to serve as evidence (security)` });
        }
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          return res.status(500).json({ error: (err as Error).message });
        }
      }
    }
    return res.status(404).json({ error: "evidence not found" });
  });

  // Screenshot OCR full-text search (#176). Scans the case's local OCR index for `q` and
  // returns one hit per matching screenshot (snippet + match count); the dashboard links each
  // hit back to the screenshot via GET /cases/:id/evidence/:file. Local-only, no AI.
  app.get("/cases/:id/ocr-search", async (req: Request, res: Response) => {
    try {
      if (!(await store.caseExists(req.params.id))) {
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      }
      const q = typeof req.query.q === "string" ? req.query.q : "";
      if (q.trim().length === 0) return res.status(400).json({ error: "missing query parameter q" });
      const index = await store.loadOcrIndex(req.params.id);
      const hits = searchOcrIndex(index, q);
      return res
        .status(200)
        .json({ enabled: isOcrSearchEnabled(), indexed: Object.keys(index).length, hits });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
