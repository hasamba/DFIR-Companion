import type { Express, Request, Response } from "express";
import { importWhileArchivingMessage, isCaseArchiving } from "../analysis/caseIngestAdmission.js";
import { parseMinSeverity } from "../analysis/severityFloor.js";
import { generatePushToken } from "../analysis/pushTokenStore.js";
import { resolvePushAuth } from "../analysis/pushAuth.js";
import { extractPushPayload } from "../analysis/pushPayload.js";
import { parseChannelInput, redactChannel } from "../analysis/notifications.js";
import { telegramChatsFromBindings } from "../analysis/slashCommandStore.js";
import type { RouteContext } from "./context.js";
import { requestAuthentication } from "../auth/types.js";
import { createImportDebugRecorder } from "../analysis/importDebug.js";
import { emitImportDebug, logSiemFallback } from "./importDebugEmit.js";
import { siemFallbackWarning } from "./importNotes.js";
import { receiveWebEvidence } from "./importReceipt.js";
import { trackToolRun } from "./importNotify.js";
import { pushImportJobHook } from "./pushImportJob.js";
import { sendPipelineError } from "./presidioApproval.js";

/**
 * Push + notification routes: the generic external push-ingest endpoint (#84) with its per-case
 * push-token management, and the global notification channel config (#58).
 *
 * Pure structural move out of createApp (see routes/system.ts for the conventions). The import
 * pipeline itself stays in createApp — this module reaches it through the RouteContext members it
 * was graduated onto: ingestStreamed (stable method) and resolveImportKind (live accessor; call
 * ctx.resolveImportKind() INSIDE the handler). NOTE: the integration-push routes
 * (/cases/:id/push/{iris,timesketch,misp,notion,clickup}) are NOT here — they belong to their own
 * integration domains and stay in createApp.
 */
export function registerPushNotifyRoutes(app: Express, ctx: RouteContext): void {
  const { store, options, serverLogger, ingestStreamed } = ctx;

  // Module-private wrapper mirroring createApp's logLine (serverLogger.info), so the moved call
  // sites stay verbatim.
  const logLine = (msg: string): void => serverLogger.info(msg);

  // ── Generic push ingest (#84) ─────────────────────────────────────────────────────────────────
  // An external tool (SIEM webhook, Velociraptor client-event poller, custom script) POSTs an alert
  // payload here with an X-DFIR-Key token. The body is any importDetect-routable shape (artifact-map,
  // SIEM alert, Hayabusa line, { source, events }, raw text…). Runs the SAME import → diff →
  // re-synthesize pipeline as the file Import button; responds 202 once the evidence and its resumable
  // import job are on disk (#3839), then imports in the background.
  app.post("/cases/:id/push", async (req: Request, res: Response) => {
    if (!options.pipeline) return res.status(501).json({ error: "AI pipeline not configured" });
    const caseId = req.params.id;
    const teamService = requestAuthentication(req)?.kind === "service-token";
    if (!teamService) {
      // Legacy single-user automation uses the global or per-case push key. In team mode the
      // central gate has already validated a case-scoped service identity, so a second secret
      // would add no authority and would make scoped-token rotation needlessly brittle.
      let caseToken: string | undefined;
      if (options.pushTokenStore) {
        try {
          caseToken = (await options.pushTokenStore.get(caseId))?.token;
        } catch {
          /* none */
        }
      }
      const bearer = (req.get("authorization") || "").replace(/^Bearer\s+/i, "");
      const presented = String(req.get("x-dfir-key") || bearer || "");
      const auth = resolvePushAuth({ globalToken: options.pushToken, caseToken, presented });
      if (!auth.ok) return res.status(auth.status).json({ error: auth.error });
    }

    if (!(await store.caseExists(caseId))) return res.status(404).json({ error: "case not found" });
    // Same write guard as the other evidence routes: a closed or archived case is immutable and
    // takes no new evidence. The caller here is an unattended webhook or poller that has no idea
    // the case was closed, so it needs the 423 as much as the dashboard does.
    const caseMeta = await store.getCaseMeta(caseId).catch(() => null);
    if (caseMeta?.status === "closed" || caseMeta?.status === "archived") {
      const action = caseMeta.status === "archived" ? "restore it" : "reopen it";
      return res
        .status(423)
        .json({ error: `Case "${caseId}" is ${caseMeta.status} — ${action} before pushing evidence` });
    }

    const { text, source, filename } = extractPushPayload(req.body);
    if (!text.trim()) return res.status(400).json({ error: "empty push payload" });
    // One recorder for this push (#1736): the detection decision, the importer's choices, the failure.
    try {
      await receiveWebEvidence(options.custodyStore, caseId, "push", Buffer.from(text, "utf8"), filename);
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
    const debug = createImportDebugRecorder();
    const kind = ctx.resolveImportKind()(filename, text, debug);
    if (kind === "unknown") {
      emitImportDebug(caseId, debug, "failed"); // the refusal's detection decision
      return res
        .status(400)
        .json({ error: "could not detect the payload type — not recognized as any supported import shape" });
    }
    if ((kind === "csv" || kind === "log") && !options.pipeline?.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for CSV/log analysis" });

    const minSeverity = parseMinSeverity(req.body?.minSeverity);
    logLine(`[push] case ${caseId}: received "${source}" → ${kind}`);
    logSiemFallback(caseId, filename, kind, debug); // #1824: a webhook's 202 is not read by the analyst
    // #1920: an archive of the case is building its file — refuse before the 202. From here to the
    // ingestStreamed call below is synchronous, and that call reserves the case, so no archive can
    // start in between.
    if (isCaseArchiving(store.casesRoot, caseId))
      return res.status(409).json({ error: importWhileArchivingMessage(caseId) });
    // #3839: the 202 goes out from inside the ingest, once the evidence and its resumable job are on
    // disk. A failure before that answers the webhook (500, or the admission's 409/423) so it retries.
    let acknowledged = false;
    const acknowledge = (): void => {
      acknowledged = true;
      res.status(202).json({ accepted: true, kind, source, ...siemFallbackWarning(kind, debug) });
    };
    const jobHook = pushImportJobHook({
      jobManager: options.jobManager,
      caseId,
      kind,
      minSeverity,
      acknowledge,
    });
    // The failure ring is the one place a failed import is logged (#1438), so a push that dies after
    // the 202 still leaves a line.
    ingestStreamed(
      caseId,
      kind,
      text,
      filename,
      minSeverity,
      undefined,
      undefined,
      undefined,
      debug,
      undefined,
      jobHook,
      undefined,
      "push",
    )
      .then((r) => {
        // The "import finished" message (#2978); none when AI is off and nothing was analyzed.
        if (r.analyzed) trackToolRun(ctx, caseId, r.storedName).finished(r.counts);
      })
      .catch((err) => {
        ctx.recordImportFailure(caseId, kind, filename, err, debug);
        if (!acknowledged) {
          const status = (err as { httpStatus?: number }).httpStatus;
          if (status === 409 || status === 423)
            return res.status(status).json({ error: (err as Error).message });
          return sendPipelineError(res, err);
        }
        trackToolRun(ctx, caseId, filename).failed(err);
        options.onAiStatus?.(caseId, {
          status: "error",
          at: new Date().toISOString(),
          detail: `push import failed: ${(err as Error).message}`,
        });
      });
  });

  // Per-case push token management (#84). GET returns the case token's EXISTENCE (never the secret —
  // that is shown once, in the 201 from /generate, and the dashboard pastes it into the curl example
  // from there) plus whether a global token covers every case, and the push URL. POST generates or
  // rotates one; DELETE clears it.
  //
  // The GET used to include the secret so a page reload could re-fill the curl example. That made
  // every read of the settings panel a chance to lift a standing credential for the case: a
  // dashboard XSS or a rogue extension could poll this endpoint silently and push arbitrary
  // evidence in. Re-generating is the recovery path, and it is loud — it invalidates the key the
  // collector is using, so the operator finds out.
  app.get("/cases/:id/push-token", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const globalConfigured = !!(options.pushToken && options.pushToken.trim());
    let rec: { token: string; createdAt: string } | null = null;
    if (options.pushTokenStore) {
      try {
        rec = await options.pushTokenStore.get(caseId);
      } catch {
        /* none */
      }
    }
    const base = (options.dashboardBaseUrl || "").replace(/\/+$/, "");
    return res.status(200).json({
      configured: !!rec,
      createdAt: rec?.createdAt ?? "",
      globalConfigured,
      storeAvailable: !!options.pushTokenStore,
      pushUrl: `${base}/cases/${encodeURIComponent(caseId)}/push`,
    });
  });

  app.post("/cases/:id/push-token/generate", async (req: Request, res: Response) => {
    if (!options.pushTokenStore) return res.status(501).json({ error: "push token store not configured" });
    const caseId = req.params.id;
    if (!(await store.caseExists(caseId))) return res.status(404).json({ error: "case not found" });
    try {
      const token = generatePushToken();
      const rec = await options.pushTokenStore.set(caseId, token, new Date().toISOString());
      options.onPushToken?.(caseId);
      return res.status(201).json({ token: rec.token, createdAt: rec.createdAt });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.delete("/cases/:id/push-token", async (req: Request, res: Response) => {
    if (!options.pushTokenStore) return res.status(501).json({ error: "push token store not configured" });
    try {
      await options.pushTokenStore.clear(req.params.id);
      options.onPushToken?.(req.params.id);
      return res.status(204).end();
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // ── Notifications (issue #58) ─────────────────────────────────────────────────────────────
  // Global channel config: Slack/Teams webhooks + SMTP email, with per-channel severity threshold
  // and per-event-kind toggles. Opt-in (the store starts empty). Secrets (webhook URLs, SMTP
  // passwords) are REDACTED in every response — the browser only learns whether each is set.

  // The env boundary for telegram: a channel may leave its bot token blank and borrow the war-room
  // bot's DFIR_TELEGRAM_BOT_TOKEN. Read LIVE per request (never captured at wiring time) so a token
  // added to .env and applied via /settings/reload takes effect without a restart.
  const telegramEnvOpts = () => ({ envTelegramBotToken: process.env.DFIR_TELEGRAM_BOT_TOKEN });

  app.get("/notifications/status", async (_req: Request, res: Response) => {
    // The chats the war-room bot is already bound to, offered as candidate destinations for a new
    // Telegram channel. Best-effort: an unreadable bindings file must not break the Settings pane,
    // which needs the two flags above far more than it needs the suggestions.
    let telegramChats: Array<{ chatId: string; caseId: string }> = [];
    if (options.slashCommandChannelStore) {
      try {
        telegramChats = telegramChatsFromBindings(await options.slashCommandChannelStore.loadAll()).map(
          ({ chatId, caseId }) => ({ chatId, caseId }),
        );
      } catch {
        /* leave the suggestions empty — the analyst can still type a chat ID */
      }
    }
    res.status(200).json({
      configured: !!options.notificationStore,
      emailEnabled: !!options.notifyEmailEnabled,
      // Lets the Settings form say "already set" on the bot token field BEFORE any channel exists.
      // A boolean only — the token itself never reaches the browser.
      telegramEnvToken: Boolean((process.env.DFIR_TELEGRAM_BOT_TOKEN ?? "").trim()),
      telegramChats,
    });
  });

  app.get("/notifications", async (_req: Request, res: Response) => {
    if (!options.notificationStore) return res.status(200).json([]);
    try {
      const opts = telegramEnvOpts();
      return res
        .status(200)
        .json((await options.notificationStore.load()).map((c) => redactChannel(c, opts)));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/notifications", async (req: Request, res: Response) => {
    if (!options.notificationStore) return res.status(501).json({ error: "notifications not configured" });
    const parsed = parseChannelInput(req.body, undefined, telegramEnvOpts());
    if (!parsed.ok || !parsed.draft)
      return res.status(400).json({ error: parsed.error ?? "invalid channel" });
    try {
      const channel = await options.notificationStore.add(parsed.draft);
      logLine(`[notify] channel added: ${channel.type} "${channel.name}" (${channel.id})`);
      return res.status(201).json(redactChannel(channel, telegramEnvOpts()));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.put("/notifications/:id", async (req: Request, res: Response) => {
    if (!options.notificationStore) return res.status(501).json({ error: "notifications not configured" });
    try {
      const existing = await options.notificationStore.get(req.params.id);
      if (!existing) return res.status(404).json({ error: "notification channel not found" });
      // Pass `existing` so a blank (redacted) webhook URL keeps the saved one.
      const parsed = parseChannelInput(req.body, existing, telegramEnvOpts());
      if (!parsed.ok || !parsed.draft)
        return res.status(400).json({ error: parsed.error ?? "invalid channel" });
      const channel = await options.notificationStore.update(req.params.id, parsed.draft);
      if (!channel) return res.status(404).json({ error: "notification channel not found" });
      return res.status(200).json(redactChannel(channel, telegramEnvOpts()));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.delete("/notifications/:id", async (req: Request, res: Response) => {
    if (!options.notificationStore) return res.status(501).json({ error: "notifications not configured" });
    try {
      const removed = await options.notificationStore.remove(req.params.id);
      if (!removed) return res.status(404).json({ error: "notification channel not found" });
      return res.status(204).end();
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Send a test notification to one channel ({ channelId }) or all configured channels. Bypasses
  // the enable/threshold/kind filters so a disabled or high-threshold channel can be verified.
  app.post("/notifications/test", async (req: Request, res: Response) => {
    if (!options.notificationStore || !options.notifier)
      return res.status(501).json({ error: "notifications not configured" });
    try {
      // An omitted channelId tests every channel; a present one must be a real id. Reading a
      // malformed one (42, [], null, "") as "omitted" sent the test to every channel (#3908).
      const channelId: unknown = req.body?.channelId;
      if (channelId !== undefined && (typeof channelId !== "string" || channelId === ""))
        return res.status(400).json({ error: "channelId must be a non-empty text id" });
      const results = await options.notifier.test(channelId, new Date().toISOString());
      if (!results.length) return res.status(404).json({ error: "no matching channel to test" });
      return res.status(200).json({ results });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
