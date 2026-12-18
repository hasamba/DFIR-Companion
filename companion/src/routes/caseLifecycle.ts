import { isAnalystCase } from "../storage/sweepCase.js";
import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { readFile } from "node:fs/promises";
import { ZodError } from "zod";
import {
  isValidCaseId,
  CaseAlreadyExistsError,
  CaseLifecycleError,
  CaseReopenedError,
} from "../storage/caseStore.js";
import { saveCreationMainSource } from "./caseMainSource.js";
import { creationPasswordHash, validateCaseCreateBody } from "./caseCreateBody.js";
import { applyCreationSeeds } from "./caseCreationSeeds.js"; // #2772
import { createCaseListServerSets } from "./caseListServerSets.js";
import { sanitizeCaseMeta } from "../analysis/casePassword.js";
import { milestoneEvent } from "../analysis/notifications.js";
import { registerSeedDemoRoutes } from "./seedDemo.js";
import { registerCaseIdentityRoutes, clearStateOutlivingCase, newCaseIdRefusal } from "./caseIdentity.js";
import {
  closeCredentialChoice,
  releaseBeforeCaseEnd,
  releaseOnCaseEnd,
  runningCollectionRefusal,
  type ReleaseReport,
} from "./cloudCredentialRelease.js"; // #2347
import { stopConclusionJobs, stopInFlightAiRuns } from "./caseCloseJobs.js"; // #2437
import { archiveCase } from "../analysis/caseArchive.js";
import {
  exportEncryptedCase,
  MIN_PASSWORD_LENGTH,
  dfircaseFilename,
  attachmentContentDisposition,
} from "../analysis/caseExportArchive.js";
import { registerEncryptedImportRoutes } from "./encryptedImport.js";
import { sendEncryptedArchiveThenDelete } from "./encryptedDelete.js"; // #2759
import { registerStateBackupRoutes } from "./stateBackups.js";
import { registerCasePushRoutes } from "./casePush.js";
import { registerCaseStateRoutes } from "./caseState.js";
import { deleteArchivesFirst, refusedWhileArchiving, withArchiveBarrier } from "./archiveImportBarrier.js"; // #1903
import { archiveStatusRefusal } from "./caseArchiveGuard.js"; // #2758
import { computeCaseStats } from "../analysis/caseStats.js";
import { ACTIVITY_CATEGORIES, type ActivityCategory } from "../analysis/activityLog.js";
import { buildManualEvent } from "../analysis/manualEntry.js";
import { announceCaseChanged, insertForensicEventInOrder } from "../analysis/forensicEventInsert.js";
import { parseImporterSpec } from "../analysis/importerSpec.js";
import { buildCustodyManifest, CUSTODY_MANIFEST_FILENAME } from "../analysis/custodyManifest.js";
import { getImporterPrompt } from "../analysis/pipeline.js";
import { registerVelociraptorSettingsRoutes } from "./velociraptorSettings.js";
import { answerArchiveFailure } from "./archiveFailure.js";
import { logExportSkip } from "./exportSkipLog.js"; // #3180
import {
  getEnvForSettings,
  updateEnv as updateEnvFile,
  reloadEnvPrefix,
  validateEnvUpdates,
  RELOADABLE_ENV_PREFIXES,
  LIVE_FROM_ENV_PREFIXES,
} from "../settings/envManager.js";
import { requestAuthentication, type AuthIdentity } from "../auth/types.js";
import type { ImportMetadata } from "../types.js";
import { readImportRows, withRecordedRows } from "../storage/importRowsLog.js";
import {
  IOC_BLOCKLIST_FILE_FORMATS,
  IOC_BLOCKLIST_REQUEST_FORMATS,
  parseBlocklistQuery,
  type IocBlocklistRequestFormat,
} from "../reports/iocBlocklist.js";
import type { RouteContext } from "./context.js";
import { lockedWriteStatus, runUnfrozenExclusive } from "./importCaseGuard.js"; // #3327

/**
 * Case-core "everything else" domain — the FINAL router-split extraction. Everything that remained in
 * createApp after the 15 prior domain modules, minus the password/unlock routes (routes/casePassword.ts).
 * Pure structural move out of createApp (see routes/system.ts for the conventions) — no handler logic
 * changed. This is the catch-all case-core surface; groups:
 *   - case lifecycle — GET/POST /cases (list/create), POST /cases/seed-demo, PATCH /cases/:id/status,
 *     POST /cases/:id/{archive,restore,delete}, GET /cases/:id/{state,stats}.
 *   - whole-case archives — GET /cases/:id/export/ioc-blocklist, POST /cases/:id/export/encrypted,
 *     POST /cases/import/encrypted. State backups (GET /cases/:id/backups, POST
 *     /cases/:id/restore-backup) moved to routes/stateBackups.ts (#2177).
 *   - integration pushes + status/reconnect — MOVED to routes/casePush.ts. They were the largest
 *     cohesive block here and the least related to the rest: this module is about a case's OWN
 *     lifecycle, while every push route is about a third-party API, its credentials and its failure
 *     modes. Splitting on that seam is what brought this file back under its size ledger cap.
 *   - manual timeline event — POST /cases/:id/events.
 *   - declarative importers CRUD — GET/POST/DELETE /importers, /importers/{prompt,reload,precedence}.
 *   - activity log — GET /cases/:id/activity-log.
 *   - settings/env + setup — GET/POST /settings/env, POST /settings/{ai-reload,reload}, GET /setup/status.
 *   - (the static app shell — GET /, /dashboard, /mobile, /manifest.webmanifest, /sw.js — moved out
 *     to routes/appShell.ts when this file hit its size cap again; it registers at the same point in
 *     the stack, immediately after this function.)
 *
 * Module-private helpers moved verbatim (used only by routes here): removeCaseFromActiveListBestEffort,
 * deleteCaseFolderBestEffort (case archive/delete plumbing). The /settings/reload allowlist now
 * lives in settings/envManager.ts as RELOADABLE_ENV_PREFIXES, beside its writable and live twins.
 * logLine/errLine mirror createApp's (serverLogger.info/error) so the moved call sites stay verbatim.
 *
 * Shared surface — reuses stable ctx fields (store, options, serverLogger, hasAiProvider), stable helpers
 * (dispatchNotify, markConclusionsOutOfDate, syncPlaybook) and the per-case serverClients resolver, plus
 * the members GRADUATED for this domain (see context.ts):
 *   - ensureDropFolders — create-case makes the drop inbox (via caseCreationSeeds.ts); the drop watcher (stays) also calls it.
 *   - runStateExclusive — the manual-event write serializes on the per-case state mutex the staying
 *     import/enrich/synthesis paths also use.
 *   - reloadImporters + importerPrecedence()/setImporterPrecedence — the importer CRUD routes mutate the
 *     in-memory registry + precedence that the staying detection seam (dispatchImport/resolveImportKind)
 *     reads, so the reload function + precedence accessor/setter were graduated rather than moved.
 */
export function registerCaseLifecycleRoutes(app: Express, ctx: RouteContext): void {
  const { store, options, serverLogger, hasAiProvider, instanceSecret, dispatchNotify, reloadImporters } =
    ctx;
  // Module-private wrappers mirroring createApp's logLine/errLine (serverLogger.info/error) so the
  // moved call sites stay verbatim.
  const logLine = (msg: string): void => serverLogger.info(msg);
  const errLine = (msg: string): void => serverLogger.error(msg);
  const withServerSets = createCaseListServerSets(ctx); // each case's set name, for the case list
  app.get("/cases", async (req: Request, res: Response) => {
    try {
      const listed = (await store.listCases()).filter(isAnalystCase); // sweep cases: AI Agent Forensics panel only (#2690)
      const visible = options.teamAuth?.visibleCaseIds(req);
      const shown = listed.filter((item) => !visible || visible.has(item.caseId)).map(sanitizeCaseMeta);
      return res.status(200).json(withServerSets(shown));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  registerCaseIdentityRoutes(app, ctx); // GET /api/next-case-id — the wizard's suggested id

  // Create a case. This is the one place a case is born (the dashboard's New case form and
  // `npm run`-style tooling call it); the extension no longer creates cases. The caseExists check
  // is only the friendly duplicate answer — two simultaneous requests both pass it, so createCase's
  // exclusive claim is the guarantee, and a loser 409s from the catch without reaching grantCreator.
  // Optional `templateId` seeds key questions; `incidentTypeId` (#236) also applies its auto-playbook.
  app.post("/cases", async (req: Request, res: Response) => {
    try {
      const { caseId, name, investigator, aiProvider, templateId, incidentTypeId, serverSetId, mainSource } =
        req.body ?? {};
      const password = req.body?.password; // optional: the New case dialog's case password
      const invalid = validateCaseCreateBody(
        { caseId, name, investigator, aiProvider, serverSetId, mainSource, password },
        (id) => !!options.serverSetStore?.has(id),
      );
      if (invalid) return res.status(400).json({ error: invalid });
      if (await store.caseExists(caseId))
        return res.status(409).json({ error: `case ${caseId} already exists` });
      const refused = await newCaseIdRefusal(ctx, caseId); // #2858 used before, #1831 still stopping
      if (refused) return res.status(409).json({ error: refused });
      const meta = await store.createCase({
        caseId,
        name: String(name).trim(),
        investigator: requestAuthentication(req)?.identity.displayName ?? investigator ?? "unknown",
        aiProvider: aiProvider ?? null,
        password: await creationPasswordHash(password), // hashed before the claim: born locked
        // A deleted case with this id may have left roles behind if its cleanup failed (#1831).
        onClaimed: () =>
          options.teamAuth?.store.deleteCaseAccess(caseId, requestAuthentication(req)?.identity),
      });
      options.teamAuth?.grantCreator(req, caseId);
      const mainSourceError = await saveCreationMainSource(ctx, caseId, mainSource); // #2594 New case picker
      // #2772: server set, template, incident type, drop folder — a failure is a seedError on the 201.
      const seedError = await applyCreationSeeds(ctx, caseId, {
        templateId,
        incidentTypeId,
        serverSetId: serverSetId ?? undefined,
      });
      dispatchNotify(
        milestoneEvent(
          caseId,
          `Investigation opened: ${name}`,
          [`Investigator: ${investigator ?? "unknown"}`],
          new Date().toISOString(),
        ),
      );
      return res.status(201).json({
        ...sanitizeCaseMeta(meta),
        ...(mainSourceError ? { mainSourceError } : {}),
        ...(seedError ? { seedError } : {}),
      });
    } catch (err) {
      if (err instanceof CaseAlreadyExistsError) return res.status(409).json({ error: err.message });
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Seed the built-in demo case — POST /cases/seed-demo (routes/seedDemo.ts).
  registerSeedDemoRoutes(app, ctx);

  // ── Case lifecycle (#119) ──────────────────────────────────────────────────────────────
  // Set a case's lifecycle status (open / closed). A closed case is eligible for archiving.
  app.patch("/cases/:id/status", async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      if (!isValidCaseId(id)) return res.status(400).json({ error: "invalid caseId" });
      if (!(await store.caseExists(id))) return res.status(404).json({ error: `case ${id} not found` });
      const { status } = req.body ?? {};
      if (status !== "open" && status !== "closed")
        return res.status(400).json({ error: "status must be 'open' or 'closed'" });
      // #2347: closing deletes the case's cloud credentials unless the analyst keeps them, and a
      // running cloud collection blocks it. Unlike archive and delete, the release FOLLOWS the
      // status change: a close is reversible and keeps the case in the list, so a vault failure is
      // reported (cloudCredentialsError) rather than refusing the close — and a close the store
      // refuses (an archived case) never costs the credentials.
      const credentials = closeCredentialChoice(req.body);
      if (!credentials) return res.status(400).json({ error: "cloudCredentials must be 'delete' or 'keep'" });
      const running = status === "closed" ? runningCollectionRefusal(ctx, id) : undefined;
      if (running) return res.status(409).json({ error: running });
      const updated = await store.setCaseStatus(id, status); // 409 for an archived case (#1809)
      logLine(`[lifecycle] case=${id} status=${status}`);
      options.onCaseLifecycle?.(id); // #2443: before the slow credential release
      if (status === "closed") logStopped(id, (await stopConclusionJobs(ctx, id)) + stopInFlightAiRuns(id));
      else void ctx.resumeVeloHuntStatusPollsForCase(id); // #3777: collects a hunt held while closed
      const released =
        status === "closed" && credentials === "delete"
          ? await releaseOnCaseEnd(ctx, req, id, "case closed")
          : {};
      return res.status(200).json({ ...sanitizeCaseMeta(updated), ...released });
    } catch (err) {
      if (err instanceof CaseLifecycleError) return res.status(err.httpStatus).json({ error: err.message });
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Best-effort: moves a case out of the active list (into _archived/) and flips its status,
  // AFTER the caller has already fully built the archive/export bytes. Failure here must NOT
  // undo or discard the archive/export itself — the caller already has (or is about to send)
  // their file; it just means the case stays visible in the active list until retried.
  // An archived case keeps no credentials (#2347), and their release is a prerequisite: if it
  // fails, the case is not moved (`credentials: true`), so it never leaves the list still holding them.
  const logStopped = (id: string, n: number) =>
    n && logLine(`[lifecycle] case=${id} stopped ${n} running analysis job(s)`);
  // #2786: reopened while the archive was built — keep the case, and its credentials, in the list.
  const reopenedOutcome = (id: string, logPrefix: string) => {
    logLine(`${logPrefix} case=${id} was reopened during the build — left in the active list`);
    return { removed: false, error: new CaseReopenedError(id).message, reopened: true } as const;
  };
  // #2793: a plain archive moves nothing, but an open case is still never archived — same re-check.
  const plainArchiveOutcome = async (
    id: string,
    logPrefix: string,
  ): ReturnType<typeof removeCaseFromActiveListBestEffort> =>
    (await store.getCaseMeta(id))?.status === "closed" ? { removed: false } : reopenedOutcome(id, logPrefix);
  async function removeCaseFromActiveListBestEffort(
    id: string,
    logPrefix: string,
    req: Request,
  ): Promise<{
    removed: boolean;
    error?: string;
    credentials?: true;
    reopened?: true;
    released?: ReleaseReport;
  }> {
    const reopened = () => reopenedOutcome(id, logPrefix);
    if ((await store.getCaseMeta(id))?.status !== "closed") return reopened();
    const release = await releaseBeforeCaseEnd(ctx, req, id, "case archived");
    if (!release.ok) return { removed: false, error: release.error, credentials: true };
    try {
      await store.archiveCaseFolder(id, "archived", true); // move + status, re-checked closed, one locked step
      logStopped(id, (await stopConclusionJobs(ctx, id)) + stopInFlightAiRuns(id)); // #3776
      logLine(`${logPrefix} case=${id} removed from active list (moved to _archived/)`);
      options.onCaseLifecycle?.(id); // #2443
      return { removed: true, released: release.report };
    } catch (err) {
      if (err instanceof CaseReopenedError) return { ...reopened(), released: release.report };
      errLine(`${logPrefix} case=${id} failed to remove from active list: ${(err as Error).message}`);
      return { removed: false, error: (err as Error).message, released: release.report };
    }
  }

  // #2247: the ZIP is built inside the case's state lock, as the encrypted export is. A backup restore
  // renames a database over the live file under that lock; unserialized, it could land mid-archive and
  // fail it with a "changed file" refusal, or ship the old database beside restored sidecar files.
  // Lock order matches the export: the archive barrier's import section is outer, this lock inner.
  const archiveCaseLocked = (id: string, caseName: string | undefined) =>
    ctx.runStateExclusive(id, () => archiveCase(store.casesRoot, id, {}, caseName, store.caseDir(id)));

  // Archive a case to a ZIP file (<casesRoot>/<caseId or name> (no password).zip). Only a closed
  // case: an open one is refused with 409 (#2758). Returns the path and a checksum manifest. With
  // { removeFromList: true }, additionally moves the case folder to _archived/ and sets
  // status: "archived" — non-destructive and reversible via POST /cases/:id/restore.
  const archiveRoute = async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      if (!isValidCaseId(id)) return res.status(400).json({ error: "invalid caseId" });
      const meta = await store.getCaseMeta(id);
      if (!meta) return res.status(404).json({ error: `case ${id} not found` });
      const refusal = archiveStatusRefusal(id, meta, true);
      if (refusal) return res.status(refusal.code).json({ error: refusal.error });
      const removeFromList = (req.body as { removeFromList?: unknown })?.removeFromList === true;
      const running = removeFromList ? runningCollectionRefusal(ctx, id) : undefined;
      if (running) return res.status(409).json({ error: running });
      logLine(`[archive] starting archive for case=${id}`);
      const result = await archiveCaseLocked(id, meta.name);
      logLine(
        `[archive] done case=${id} files=${result.manifest.totalFiles} bytes=${result.manifest.totalBytes} path=${result.archivePath}`,
      );
      // Evidence just left the instance, so every artifact under custody gets an `exported` event
      // (#231), after the archive exists (a failed export must never log one that happened) and
      // before removeFromList: custody paths are case-relative, so the move to _archived/ is fine.
      await options.custodyStore?.recordExport(id, {
        exportedBy: meta.investigator || "analyst",
        destination: `zip archive: ${result.archivePath}`,
        onSkipped: logExportSkip(ctx, id),
      });
      const outcome = removeFromList
        ? await removeCaseFromActiveListBestEffort(id, "[archive]", req)
        : await plainArchiveOutcome(id, "[archive]");
      const reopened = "reopened" in outcome; // #2786/#2793: refused — the case was reopened mid-build
      return res.status(reopened ? 409 : 200).json({
        ...result,
        removedFromList: outcome.removed,
        ...(outcome.error ? { removeFromListError: outcome.error } : {}),
        ...(reopened ? { error: outcome.error } : {}),
        ...outcome.released,
      });
    } catch (err) {
      errLine(`[archive] error case=${req.params.id}: ${(err as Error).message}`);
      return answerArchiveFailure(res, err); // #2794: a damaged state file is a named 409
    }
  };
  app.post("/cases/:id/archive", withArchiveBarrier(ctx, archiveRoute));

  // Restore a case previously archived via the removeFromList option: moves it back from
  // _archived/ into the active cases root and sets status to "closed" — also for a legacy case
  // archived while open, before archiving required a closed case (#2758). Every change then goes
  // through an explicit Reopen (PATCH /cases/:id/status); the dashboard says so (#2466).
  app.post("/cases/:id/restore", async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      if (!isValidCaseId(id)) return res.status(400).json({ error: "invalid caseId" });
      const meta = await store.getCaseMeta(id);
      if (!meta) return res.status(404).json({ error: `case ${id} not found` });
      if (meta.status !== "archived" && !store.isInArchive(id))
        return res.status(400).json({ error: `case ${id} is not archived` });
      if (refusedWhileArchiving(store.casesRoot, id, res)) return; // never move it under an export (#2145)
      const updated = await store.restoreCaseFolder(id, "closed"); // move + status in one locked step
      logLine(`[restore] case=${id} restored from _archived/`);
      options.onCaseLifecycle?.(id); // #2443
      return res.status(200).json(updated);
    } catch (err) {
      if (err instanceof CaseLifecycleError) return res.status(err.httpStatus).json({ error: err.message }); // #2771
      errLine(`[restore] error case=${req.params.id}: ${(err as Error).message}`);
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Delete only after building an archive; revoke roles and service identities only after success,
  // inside the delete's lock so a create of the same id cannot land before the revoke (#1826).
  async function deleteCaseFolderBestEffort(id: string, actor?: AuthIdentity) {
    try {
      const afterDelete = () => clearStateOutlivingCase(ctx, id, actor);
      await store.deleteCaseFolder(id, { closedOnly: true, afterDelete }); // status re-checked (#1808)
    } catch (err) {
      const message = (err as Error).message;
      errLine(`[delete] case=${id} failed to delete: ${message}`);
      return { deleted: false, error: message };
    }
    logLine(`[delete] case=${id} deleted`);
    return { deleted: true };
  }

  // Permanently delete a case: optionally archives it first (ZIP or encrypted), then removes its
  // folder from disk entirely — irreversible. Only allowed once a case is closed or archived (an
  // open case must be closed first, mirroring the restriction on archiving). If the archive step
  // is requested and succeeds but the delete step then fails, the response still reflects the
  // successful archive (never silently discarded) — same principle as
  // removeCaseFromActiveListBestEffort above.
  // Known limitation: per-case in-memory state (capture buffers, synth timers/in-flight flags,
  // Velociraptor hunt timers, drop-folder scan trackers — all keyed by caseId) is never explicitly
  // cleared on delete, same pre-existing gap as archiveCaseFolder. A write already in flight when
  // a case is closed→archived→deleted in quick succession could still try to touch the now-gone
  // folder and error out. Accepted for now (writes are already blocked once closed/archived; this
  // is a single-user localhost tool) — not fixed here to avoid scope creep into unrelated timers.
  const deleteRoute = async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      if (!isValidCaseId(id)) return res.status(400).json({ error: "invalid caseId" });
      const meta = await store.getCaseMeta(id);
      if (!meta) return res.status(404).json({ error: `case ${id} not found` });
      if (meta.status !== "closed" && meta.status !== "archived") {
        return res
          .status(400)
          .json({ error: `case ${id} must be closed or archived before it can be deleted` });
      }
      const body = (req.body ?? {}) as { archiveFirst?: unknown; password?: unknown };
      const { archiveFirst, password } = body;
      if (archiveFirst !== "none" && archiveFirst !== "zip" && archiveFirst !== "encrypted") {
        return res.status(400).json({ error: `archiveFirst must be 'none', 'zip', or 'encrypted'` });
      }
      // The whole request is validated before any credential changes (#2347).
      const badPassword =
        archiveFirst === "encrypted" &&
        (typeof password !== "string" || password.length < MIN_PASSWORD_LENGTH);
      if (badPassword)
        return res.status(400).json({ error: `password must be at least ${MIN_PASSWORD_LENGTH} characters` });
      const running = runningCollectionRefusal(ctx, id);
      if (running) return res.status(409).json({ error: running });
      // #2347: the credentials go BEFORE the archive is built, so their custody entries travel in it —
      // the folder, and its custody log, are gone after the delete. Their release is a prerequisite:
      // if it fails, nothing is archived or deleted. A delete that fails after it leaves a closed case
      // without credentials, which is what closing does by default anyway.
      const release = await releaseBeforeCaseEnd(ctx, req, id, "case deleted");
      if (!release.ok) return res.status(500).json({ error: release.error });
      const released = release.report;

      if (archiveFirst === "encrypted" && typeof password === "string") {
        // #2759: a durable copy is written to the cases root first; a failed write is a 500, no delete.
        return await sendEncryptedArchiveThenDelete(ctx, res, { id, name: meta.name, password }, () =>
          deleteCaseFolderBestEffort(id, requestAuthentication(req)?.identity),
        );
      }

      let archiveResult: Awaited<ReturnType<typeof archiveCase>> | undefined;
      if (archiveFirst === "zip") {
        archiveResult = await archiveCaseLocked(id, meta.name);
        logLine(`[delete] case=${id} archived to ZIP before deletion: ${archiveResult.archivePath}`);
      }

      const { deleted, error: deleteError } = await deleteCaseFolderBestEffort(
        id,
        requestAuthentication(req)?.identity,
      );

      return res.status(200).json({
        deleted,
        ...released,
        ...(deleteError ? { deleteError } : {}),
        ...(archiveResult
          ? { archivePath: archiveResult.archivePath, manifest: archiveResult.manifest }
          : {}),
      });
    } catch (err) {
      if ((err as Error).message.includes("does not exist")) {
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      }
      errLine(`[delete] error case=${req.params.id}: ${(err as Error).message}`);
      return answerArchiveFailure(res, err); // #2794: a damaged state file is a named 409
    }
  };
  app.post("/cases/:id/delete", withArchiveBarrier(ctx, deleteRoute, deleteArchivesFirst));

  registerCaseStateRoutes(app, ctx); // GET /cases/:id/state — the case as the dashboard reads it

  // Per-IOC corroboration: { iocId: [tools that observed it] }, derived on demand by matching each
  // IOC value against the forensic events' sources (same scope/legitimate filtering as the report).
  // Powers the dashboard's "⊕ N sources" badge on IOCs (#35 Phase 3).
  // Case introspection stats (#241): totals, event-count-by-source, and daily import velocity for
  // the CURRENT case only — powers the Diagnostics tab "Case Statistics" panel. Derived on read,
  // no caching (same as host-ranking below). Disk usage is intentionally NOT included here — it's
  // global, not per-case, and already served by GET /disk-stats.
  app.get("/cases/:id/stats", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      if (!(await store.caseExists(req.params.id))) {
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      }
      const state = await options.stateStore.load(req.params.id);
      const importLog: ImportMetadata[] = [];
      try {
        const log = await readFile(store.importsLogPath(req.params.id), "utf8");
        for (const line of log.split("\n")) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            importLog.push(JSON.parse(trimmed) as ImportMetadata);
          } catch {
            /* skip a malformed audit line */
          }
        }
      } catch {
        /* no imports for this case yet */
      }
      const recorded = await readImportRows(store, req.params.id); // #2790
      return res.status(200).json(computeCaseStats(state, withRecordedRows(importLog, recorded)));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Export a clean IOC block-list for network/firewall teams (issue #87). Supports three formats:
  // txt (one value per line, grouped by type, with header comments), csv (minimal columnar format
  // for TIP ingestion/ticketing), and stix (indicators-only STIX 2.1 bundle). Severity is derived
  // from the worst enrichment verdict; scope/legitimate filters always apply. format=summary returns
  // JSON — the match count and why the rest were left out — for the dialog's live count (#1807).
  //
  // Query params: format (txt|csv|stix|summary, default txt), minSeverity (Critical|High|Medium|Low|
  // Info, default Medium), types (comma-separated ip,domain,url,hash,email), verdictOnly (true|false).
  app.get("/cases/:id/export/ioc-blocklist", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    const fmt = String(req.query.format ?? "txt") as IocBlocklistRequestFormat;
    if (!IOC_BLOCKLIST_REQUEST_FORMATS.includes(fmt)) {
      return res.status(400).json({ error: "format must be txt, csv, stix, or summary" });
    }
    try {
      const data = await options.reportWriter.iocBlocklist(
        req.params.id,
        fmt,
        parseBlocklistQuery(req.query),
        requestAbortSignal(res),
      );
      if (clientGone(res)) return; // #1915
      res.setHeader("Cache-Control", "private, no-cache");
      if (fmt === "summary") return res.status(200).json(data);
      const file = IOC_BLOCKLIST_FILE_FORMATS[fmt];
      res.type(file.contentType);
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="ioc-blocklist-${req.params.id}.${file.extension}"`,
      );
      return res.send(typeof data === "string" ? data : JSON.stringify(data, null, 2));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Export the ENTIRE case as a password-encrypted archive (replaces issue #56's JSON-only
  // snapshot, which never included screenshots or raw evidence bytes — only references to them).
  // The whole case directory is zipped, then AES-256-GCM encrypted under a password the analyst
  // chooses. Only openable via another DFIR Companion's Import (see analysis/caseEncryption.ts +
  // caseExportArchive.ts). Password travels in the POST body, not the URL/query string.
  const exportEncryptedRoute = async (req: Request, res: Response) => {
    try {
      const { id } = req.params;
      if (!isValidCaseId(id)) return res.status(400).json({ error: "invalid caseId" });
      const password = (req.body as { password?: unknown })?.password;
      if (typeof password !== "string" || password.length < MIN_PASSWORD_LENGTH) {
        return res.status(400).json({ error: `password must be at least ${MIN_PASSWORD_LENGTH} characters` });
      }
      const meta = await store.getCaseMeta(id);
      const removeFromList = (req.body as { removeFromList?: unknown })?.removeFromList === true;
      const refusal = archiveStatusRefusal(id, meta, removeFromList); // a plain export is no archive
      if (refusal) return res.status(refusal.code).json({ error: refusal.error });
      const running = removeFromList ? runningCollectionRefusal(ctx, id) : undefined;
      if (running) return res.status(409).json({ error: running });
      // The signed custody manifest travels inside the archive, so the recipient can verify the
      // chain — including its length, which the log alone cannot vouch for (#231).
      const custodyManifest = options.custodyStore
        ? [
            {
              path: CUSTODY_MANIFEST_FILENAME,
              data: Buffer.from(
                JSON.stringify(
                  await buildCustodyManifest(store, options.custodyStore, id, instanceSecret),
                  null,
                  2,
                ),
                "utf8",
              ),
            },
          ]
        : [];
      const archive = await exportEncryptedCase(store, id, password, custodyManifest, {
        runExclusive: ctx.runStateExclusive,
      });
      const filename = dfircaseFilename(id, meta?.name);
      // Same as the ZIP path: the evidence is leaving, so the chain records it (#231).
      await options.custodyStore?.recordExport(id, {
        exportedBy: meta?.investigator || "analyst",
        destination: `encrypted archive: ${filename}`,
        onSkipped: logExportSkip(ctx, id),
      });
      const outcome = removeFromList
        ? await removeCaseFromActiveListBestEffort(id, "[export]", req)
        : { removed: false };
      res.type("application/octet-stream");
      res.setHeader("Content-Disposition", attachmentContentDisposition(filename));
      res.setHeader("Cache-Control", "private, no-cache");
      res.setHeader("X-Case-Removed-From-List", String(outcome.removed));
      if (outcome.credentials) res.setHeader("X-Case-Remove-Error", "cloud-credentials"); // #2347
      if ("reopened" in outcome) res.setHeader("X-Case-Remove-Error", "case-reopened"); // #2786
      return res.send(archive);
    } catch (err) {
      if ((err as Error).message.includes("does not exist")) {
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      }
      return answerArchiveFailure(res, err); // #2794: a damaged state file is a named 409
    }
  };
  app.post("/cases/:id/export/encrypted", withArchiveBarrier(ctx, exportEncryptedRoute));

  // Import a `.dfircase` encrypted archive into a NEW case — POST /cases/import/encrypted
  // (routes/encryptedImport.ts).
  registerEncryptedImportRoutes(app, ctx);

  // State backups (#180) — GET /cases/:id/backups, POST /cases/:id/restore-backup (routes/stateBackups.ts).
  registerStateBackupRoutes(app, ctx);
  // Outbound pushes to systems of record (IRIS, Timesketch, MISP, Notion, ClickUp, Jira,
  // ServiceNow) live in routes/casePush.ts — see that file for why they are not here.
  registerCasePushRoutes(app, ctx);

  // Manually add a forensic event the AI didn't catch. Appended to the timeline (kept sorted by
  // event time). The conclusions are then marked out of date (#1599): the analyst's Re-synthesize
  // weaves it into findings/MITRE (a high-severity manual event earns a finding via the backfill).
  // Synthesis preserves the timeline, so it survives.
  app.post("/cases/:id/events", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    const caseId = req.params.id;
    try {
      const event = buildManualEvent(req.body);
      const stateStore = options.stateStore;
      // #2060: one indexed insert at its time-ordered place, not a whole-case load, sort and save.
      await runUnfrozenExclusive(ctx, caseId, () => insertForensicEventInOrder(stateStore, caseId, event));
      announceCaseChanged(options, caseId); // after the lock; dashboards get a coalesced push
      await ctx.markConclusionsOutOfDate(caseId, "manual event added"); // #1599: no run of its own
      logLine(`[manual] ${caseId} added event ${event.id} (${event.severity})`);
      return res.status(201).json(event);
    } catch (err) {
      if (err instanceof ZodError)
        return res.status(400).json({ error: err.issues.map((i) => i.message).join("; ") });
      return res.status(lockedWriteStatus(err)).json({ error: (err as Error).message });
    }
  });
  // User-authored declarative importers (external plugin layer). GLOBAL, shared across cases — these
  // CRUD the registry of import shapes the analyst can add without code. Unconfigured ⇒ empty list /
  // 501 on writes. A save/delete/reload re-reads the on-disk registry (reloadImporters) so the in-
  // memory copy + the detection seam (resolveImportKind) stay current without the #1-gotcha restart.
  app.get("/importers", async (_req: Request, res: Response) => {
    if (!options.importerStore)
      return res.status(200).json({ importers: [], precedence: "builtin-first", errors: [] });
    return res.status(200).json({
      importers: ctx.importerRegistry().meta,
      precedence: ctx.importerPrecedence(),
      errors: ctx.importerRegistry().errors,
    });
  });

  app.get("/importers/prompt", (_req: Request, res: Response) => {
    if (!options.pipeline) return res.status(501).json({ error: "pipeline not configured" });
    return res.status(200).json({ prompt: getImporterPrompt() });
  });

  app.post("/importers", async (req: Request, res: Response) => {
    if (!options.importerStore) return res.status(501).json({ error: "custom importers not configured" });
    const body = req.body?.spec ?? req.body;
    const parsed = parseImporterSpec(body);
    if (!parsed.ok) return res.status(400).json({ error: "invalid importer", errors: parsed.errors });
    try {
      await options.importerStore.save(parsed.spec);
      await reloadImporters();
      return res.status(201).json({ id: parsed.spec.id });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.delete("/importers/:id", async (req: Request, res: Response) => {
    if (!options.importerStore) return res.status(501).json({ error: "custom importers not configured" });
    try {
      const removed = await options.importerStore.delete(req.params.id);
      if (!removed) return res.status(404).json({ error: "importer not found" });
      await reloadImporters();
      return res.status(200).json({ removed: true });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/importers/reload", async (_req: Request, res: Response) => {
    if (!options.importerStore) return res.status(501).json({ error: "custom importers not configured" });
    try {
      await reloadImporters();
      return res
        .status(200)
        .json({ importers: ctx.importerRegistry().meta, errors: ctx.importerRegistry().errors });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.put("/importers/precedence", async (req: Request, res: Response) => {
    if (!options.importerStore) return res.status(501).json({ error: "custom importers not configured" });
    const p = req.body?.precedence;
    if (p !== "builtin-first" && p !== "external-first")
      return res.status(400).json({ error: "precedence must be 'builtin-first' or 'external-first'" });
    try {
      await options.importerStore.setPrecedence(p);
      ctx.setImporterPrecedence(p);
      options.onImporters?.();
      return res.status(200).json({ precedence: p });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
  // Per-case investigation activity log (#238): every security-relevant action taken on this
  // case, newest first. Filter by category; cap by limit (default 200, so a long-lived case
  // doesn't dump its entire history in one response).
  app.get("/cases/:id/activity-log", async (req: Request, res: Response) => {
    if (!options.activityLogStore) return res.status(501).json({ error: "activity log not configured" });
    const rawCategory = typeof req.query.category === "string" ? req.query.category : "";
    const category = (ACTIVITY_CATEGORIES as readonly string[]).includes(rawCategory)
      ? (rawCategory as ActivityCategory)
      : undefined;
    const rawLimit = Number(req.query.limit);
    const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(1000, Math.floor(rawLimit)) : 200;
    try {
      return res.status(200).json(await options.activityLogStore.load(req.params.id, { category, limit }));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
  // Settings: read/write the .env file so the dashboard can configure the companion.
  app.get("/settings/env", async (_req: Request, res: Response) => {
    try {
      const env = await getEnvForSettings();
      return res.json({ env });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/settings/env", async (req: Request, res: Response) => {
    try {
      const { updates, unset = [] } = req.body ?? {}; // unset: blank Settings selects back to "not set" (#1785)
      if (!updates || typeof updates !== "object" || Array.isArray(updates)) {
        return res.status(400).json({ error: "updates must be an object" });
      }
      const rejected = validateEnvUpdates(updates as Record<string, unknown>, unset); // values are as untrusted as keys (#422)
      if (rejected.length > 0) {
        // Log it: a rejected save is a real misconfiguration (a Settings field whose key was never
        // allowlisted), and with the 400 shown only in a corner of the modal it left no trace at all.
        // A key is also rejected when its value cannot be saved losslessly (#2280).
        const why = "not on the writable allowlist, or a value that cannot be saved as written";
        errLine(`POST /settings/env rejected ${rejected.length} key(s) (${why}): ${rejected.join(", ")}`);
        return res.status(400).json({ error: `rejected keys (${why}): ${rejected.join(", ")}` });
      }
      await updateEnvFile(updates as Record<string, string>, unset as string[]);
      return res.json({ ok: true });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  registerVelociraptorSettingsRoutes(app, ctx); // GET /settings/browse-fs, POST …/download-latest

  // Apply the just-saved DFIR_AI_* values from .env into process.env WITHOUT a full restart, so the
  // first-run wizard (#181) can save → reload → POST /diagnostics/ai-test in one flow (buildProvider()
  // reads process.env live). This does NOT rebuild the analysis pipeline — /health.aiEnabled stays
  // false until a restart — it only lets the live connectivity probe see the new config. Mirrors the
  // IRIS/Velociraptor reconnect routes' reloadEnvPrefix pattern.
  app.post("/settings/ai-reload", async (_req: Request, res: Response) => {
    try {
      // Reload BOTH the vision family (renamed DFIR_VISION_*) and the legacy DFIR_AI_* prefix (still
      // honored as a fallback, and covers DFIR_AI_SYNTH_*/VELO/SECOND_OPINION), so the wizard's
      // save → reload → ai-test flow sees new config under either naming without a restart.
      const applied = [...(await reloadEnvPrefix("DFIR_VISION_")), ...(await reloadEnvPrefix("DFIR_AI_"))];
      return res.json({ ok: true, applied });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Generic counterpart of /settings/ai-reload for the comprehensive Setup wizard (#181): apply a
  // just-saved DFIR_<PREFIX>_* group from .env into process.env without a restart, so a "Save & test"
  // step sees the new config. ALLOWLISTED — the prefix must be a known integration group, so a request
  // can't reload arbitrary env (and the route never reads/returns secret VALUES, only the applied keys).
  //
  // Applying the env is only half the job (#178): the integration clients and provider sets are built
  // ONCE at startup, so until ctx.rebuildForPrefix swapped them the route updated process.env and
  // nothing else — a corrected MISP URL stayed stale in the live push client, and the wizard reported
  // "✓ Saved & configured" (that check reads process.env) while the running server ignored the change.
  // `rebuilt` names the components actually swapped; it is empty for a prefix with nothing to rebuild
  // (DFIR_TOOL_ and friends — see rebuildForPrefix in server.ts for why each is excluded).
  // The allowlist itself lives in settings/envManager.ts, beside the WRITABLE one it has always been
  // described as mirroring.
  app.post("/settings/reload", async (req: Request, res: Response) => {
    try {
      const prefix = typeof req.body?.prefix === "string" ? req.body.prefix.trim() : "";
      if (!prefix) return res.status(400).json({ error: "prefix is required" });
      if (!RELOADABLE_ENV_PREFIXES.has(prefix)) {
        return res.status(400).json({ error: `prefix not in the reloadable allowlist: ${prefix}` });
      }
      const applied = await reloadEnvPrefix(prefix);
      const rebuilt = ctx.rebuildForPrefix(prefix);
      return res.json({ ok: true, applied, rebuilt, live: LIVE_FROM_ENV_PREFIXES.has(prefix) });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Aggregate "is this integration configured?" status for the Setup wizard's progress (✓/○) — derived
  // live from process.env so it reflects values just saved+reloaded (no restart). Required-config groups
  // only: each entry is configured when its mandatory key(s) are present. No external calls, no secret
  // values — only booleans. (Per-feature deep status/connectivity lives in /iris/status etc.)
  app.get("/setup/status", (_req: Request, res: Response) => {
    const has = (k: string): boolean => !!(process.env[k] && process.env[k].trim());
    const d = ctx.serverClients.forDefault();
    const inDefault = (tool: "iris" | "timesketch" | "velociraptor"): boolean => d.ok && !!d.servers[tool];
    res.status(200).json({
      ai: !!hasAiProvider() || has("DFIR_VISION_PROVIDER") || has("DFIR_AI_PROVIDER"),
      velociraptor: inDefault("velociraptor"),
      iris: inDefault("iris"),
      timesketch: inDefault("timesketch"),
      notion: !!options.notionClient || has("DFIR_NOTION_TOKEN"),
      clickup: !!options.clickupClient || has("DFIR_CLICKUP_TOKEN"),
      push: !!options.pushTokenStore || has("DFIR_PUSH_TOKEN"),
      notifications: !!options.notificationStore,
      enrichment: {
        virustotal: has("DFIR_VT_KEY"),
        abuseipdb: has("DFIR_ABUSEIPDB_KEY"),
        huntingch: has("DFIR_HUNTINGCH_KEY") || has("DFIR_MB_KEY"),
        crowdstrike: has("DFIR_CROWDSTRIKE_CLIENT_ID") && has("DFIR_CROWDSTRIKE_CLIENT_SECRET"),
        shodan: has("DFIR_SHODAN_KEY"),
        misp: has("DFIR_MISP_URL") && has("DFIR_MISP_KEY"),
        yeti: has("DFIR_YETI_URL") && has("DFIR_YETI_KEY"),
        opencti: has("DFIR_OPENCTI_URL") && has("DFIR_OPENCTI_KEY"),
        rockyraccoon: has("DFIR_ROCKYRACCOON_KEY"),
        geoip: has("DFIR_GEOIP_KEY"),
      },
      exposure: {
        leakcheck: has("DFIR_LEAKCHECK_KEY"),
        hibp: has("DFIR_HIBP_KEY"),
        dehashed: has("DFIR_DEHASHED_KEY"),
        shodan: has("DFIR_SHODAN_KEY"),
      },
      nsrl: has("DFIR_NSRL_DB") || has("DFIR_NSRL_FILE") || !!options.nsrlStore,
      // Not reloadable, so this turns true only after a restart: the tick means active, not typed.
      presidio: has("DFIR_PRESIDIO_URL"),
    });
  });
}
