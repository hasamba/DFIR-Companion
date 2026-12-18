/**
 * The maintenance timers a real server run arms at startup: expired-session cleanup, automatic state
 * backup, and periodic evidence re-verification. Lifted out of startServer by #416.
 *
 * THEY REUSE A PATTERN, NOT A CONCERN. The integrity sweep is scheduled beside the backup timer
 * rather than inside BackupManager on purpose: state backups and custody verification are unrelated,
 * and folding one into the other would only couple them. The session sweep (#676) sits here for the
 * same reason. What they share is the shape — an interval, `.unref()`d so it never blocks process
 * exit, doing best-effort work that must never throw into the request path.
 *
 * They are OPT-OUT by absence: a zero interval arms no timer, and no authStore arms no session
 * sweep. That is what createApp-only tests and the scripts/* pipelines get, since they never call
 * this at all.
 */
import { startupSigmaUpdateCheck } from "./sigmaRules.js";
import { startupRulePackCheck } from "./rulePack.js";
import { join } from "node:path";
import { stat } from "node:fs/promises";
import type { CaseStore } from "../storage/caseStore.js";
import { reconcileArchiveLabels } from "../storage/caseArchiveReconcile.js";
import { finishInterruptedDeletes, findLegacyOrphanFolders } from "../storage/caseDeleteRecovery.js";
import { BackupManager, resolveBackupConfig } from "../storage/backupManager.js";
import { EvidenceIntegrityMonitor, resolveIntegrityConfig } from "../analysis/custodyIntegrity.js";
import type { CustodyStore } from "../analysis/custody.js";
import { milestoneEvent } from "../analysis/notifications.js";
import type { Notifier } from "../integrations/notify/notifyDispatch.js";
import type { AuditExporter } from "../integrations/audit/auditExporter.js";
import { getServerLogger, logLine, warnLine } from "../logging/serverLogger.js";
import { clearStateOutlivingCase } from "../routes/caseIdentity.js";
import type { AppOptions } from "./appOptions.js";
import { DEMO_CASE_ID_DEFAULT, seedDemoCase } from "../analysis/seedDemoCase.js";
import { seedDemoWithCustody } from "../analysis/seedDemoEvidence.js";
import { resolveUpdateMode, UPDATE_CHECK_THROTTLE_MS } from "../analysis/updateCheck.js";
import { performUpdateCheck } from "../analysis/updateCheckRun.js";
import type { UpdateCheckStore } from "../analysis/updateCheckStore.js";
import type { AuthStore } from "../auth/authStore.js";
import type { ServerSetStore } from "../integrations/serverSets/serverSetStore.js";
import type { ServerClients } from "../integrations/serverSets/types.js";
import type { VelociraptorClientStore } from "../analysis/velociraptorClientStore.js";
import {
  EXPORT_STAGING_DIRNAME,
  SHARED_DELIVERY_DIRNAME,
  sweepStaleStaging,
} from "../storage/exportStaging.js";
import { sweepStaleAtomicTemps } from "../storage/staleTempSweep.js";
import { keepChatRosterDurable } from "../analysis/ai/watson/rosterRead.js";
import { generationOf, runInCaseScope } from "../storage/caseIncarnation.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import {
  startCloudCollectRecovery,
  type CloudCollectRecoverer,
} from "../integrations/cloudAccounts/collectRecovery.js";

/**
 * Delay before the FIRST evidence-integrity sweep after boot. Long enough to stay out of the startup
 * path (re-hashing every artifact must not sit in it), short enough that Diagnostics reports a real
 * answer rather than "not verified yet" for a whole interval (#231).
 */
const INITIAL_INTEGRITY_SWEEP_DELAY_MS = 60_000;

/**
 * How often to delete expired team-mode sessions (#676).
 *
 * Six hours, not minutes: an expired session is already unusable — listSessions filters it out and
 * authenticateSession refuses and deletes it — so this sweep buys disk, never security, and there is
 * nothing to race. A lapsed row therefore waits up to one interval before it goes, which even at the
 * shortest TTL the server accepts (15 minutes) is a handful of rows per signed-in analyst.
 */
const SESSION_SWEEP_INTERVAL_MS = 6 * 60 * 60 * 1000;

export interface MaintenanceDeps {
  store: CaseStore;
  custodyStore: CustodyStore;
  notifier: Notifier;
  /** Used to deep-link an integrity alert back to the affected case. */
  dashboardBaseUrl: string;
  /** Team mode only. Absent in solo mode, where there is no session table to sweep. */
  authStore?: AuthStore;
}

export interface MaintenanceTasks {
  backupManager: BackupManager;
  integrityMonitor: EvidenceIntegrityMonitor;
}

/** Arm both maintenance timers and hand back the two objects createApp also needs in its options. */
export function startMaintenanceTasks({
  store,
  custodyStore,
  notifier,
  dashboardBaseUrl,
  authStore,
}: MaintenanceDeps): MaintenanceTasks {
  // Expired team-mode sessions (#676). Same shape as the two timers below — an interval, .unref()'d,
  // best-effort — and armed only in team mode. Swept once at startup too, because a restart is the
  // one moment a deployment is certain to have accumulated lapsed sessions since the last sweep.
  if (authStore) {
    const sweepSessions = (): void => {
      try {
        const removed = authStore.deleteExpiredSessions();
        if (removed > 0) logLine(`[auth] swept ${removed} expired session(s)`);
      } catch (e) {
        // A sweep failure must never reach the request path: the rows stay, nothing else breaks.
        warnLine(`[auth] expired-session sweep failed: ${(e as Error).message}`);
      }
    };
    sweepSessions();
    const sessionTimer = setInterval(sweepSessions, SESSION_SWEEP_INTERVAL_MS);
    sessionTimer.unref();
  }

  // Export staging (#1851): an export killed mid-run never reaches the finally that removes its
  // private copy (a whole case database, or an evidence file). Each new export sweeps day-old
  // leftovers; this sweep at startup removes them without waiting for the next export.
  // The team-mode MCP delivery copies on the share (#1856) are swept the same way — and again every
  // six hours, because a copy whose removal failed is evidence readable on the share, and waiting for
  // the next restart or the next delivery could mean waiting for ever.
  const sweepStaging = (dirname: string): void => {
    void sweepStaleStaging(join(store.casesRoot, dirname)).then(
      (removed) => {
        if (removed > 0) logLine(`[export] removed ${removed} stale staging folder(s) from ${dirname}`);
      },
      (e: unknown) => warnLine(`[export] ${dirname} sweep failed: ${(e as Error).message}`),
    );
  };
  sweepStaging(EXPORT_STAGING_DIRNAME);
  // #2770: an archive killed mid-write leaves its `<name>.zip.<uuid>.tmp` in the cases root.
  void sweepStaleAtomicTemps(store.casesRoot).then(
    (removed) => {
      if (removed > 0) logLine(`[archive] removed ${removed} stale temp file(s) from the cases root`);
    },
    (e: unknown) => warnLine(`[archive] stale temp sweep failed: ${(e as Error).message}`),
  );
  // #2437: a crash between an archive/restore folder move and its relabel leaves the folder and the
  // status disagreeing. Reconciled to "archived" once at startup, so Restore works on it again.
  void reconcileArchiveLabels(store, (id, e) =>
    warnLine(`[archive] could not reconcile case=${id} folder and status: ${e.message}`),
  ).then(
    (healed) => {
      if (healed > 0) logLine(`[archive] reconciled ${healed} case(s) whose folder and status disagreed`);
    },
    (e: unknown) => warnLine(`[archive] folder/status reconcile failed: ${(e as Error).message}`),
  );
  sweepStaging(SHARED_DELIVERY_DIRNAME);
  const deliverySweepTimer = setInterval(
    () => sweepStaging(SHARED_DELIVERY_DIRNAME),
    SESSION_SWEEP_INTERVAL_MS,
  );
  deliverySweepTimer.unref();

  // Automatic state backup (#180): snapshot SNAPSHOT_STATE_FILES before synthesis + on a timer.
  const backupConfig = resolveBackupConfig(process.env);
  // A restore rewinds watson-chat.json: Watson's mask roster is folded into its sidecar first.
  const backupManager = new BackupManager(store, backupConfig, { beforeRestore: keepChatRosterDurable });
  if (backupConfig.intervalMs > 0) {
    // Time-based: only back up cases that have changed since the last scheduled backup.
    const lastScheduledBackupAt = new CaseKeyedMap<number>(() => store.casesRoot); // #1866
    const runScheduledBackups = async (): Promise<void> => {
      const cases = await store.listCases().catch(() => []);
      for (const c of cases) {
        const invPath = join(store.stateDir(c.caseId), "investigation.json");
        let mtime: number;
        try {
          mtime = (await stat(invPath)).mtimeMs;
        } catch {
          continue; // case has no investigation.json yet
        }
        const lastAt = lastScheduledBackupAt.get(c.caseId) ?? 0;
        if (mtime > lastAt) {
          try {
            // #1855: the backup is work of the incarnation just listed — refused if it is gone.
            const backup = () => backupManager.createBackup(c.caseId, "scheduled");
            const { prune } = await runInCaseScope(store.casesRoot, c.caseId, backup, generationOf(c));
            lastScheduledBackupAt.set(c.caseId, Date.now());
            // The byte cap holds everything it is allowed to delete; when the survivors are all
            // exempt (newest backup, newest pre-synthesis) it cannot be met. Say so rather than
            // silently overrunning — deleting the last recovery point would be the worse bug (#295).
            if (prune.overBudget) {
              logLine(
                `[backup] ${c.caseId} is over the ${backupConfig.maxBytes}-byte budget ` +
                  `(${prune.totalBytes} bytes in backups that cannot be pruned further)`,
              );
            }
          } catch (e) {
            logLine(`[backup] scheduled backup for ${c.caseId} failed: ${(e as Error).message}`);
          }
        }
      }
    };
    const backupTimer = setInterval(() => {
      void runScheduledBackups();
    }, backupConfig.intervalMs);
    backupTimer.unref();
    logLine(
      `[backup] automatic backups every ${backupConfig.intervalMs / 1000}s (retain ${backupConfig.retain}` +
        `${backupConfig.maxBytes > 0 ? `, max ${backupConfig.maxBytes} bytes per case` : ", no byte cap"})`,
    );
  }

  // Periodic evidence re-verification (#231 item 3). Scheduled here beside the backup timer rather
  // than inside BackupManager: it reuses that scheduling PATTERN, but state backups and custody
  // verification are unrelated concerns and folding one into the other would only couple them.
  const integrityConfig = resolveIntegrityConfig(process.env);
  const integrityMonitor = new EvidenceIntegrityMonitor(store, custodyStore, integrityConfig, (sweep) => {
    const problems = [
      sweep.failedArtifacts ? `${sweep.failedArtifacts} artifact(s) failed verification` : "",
      sweep.chainBreaks ? `${sweep.chainBreaks} custody-log chain break(s)` : "",
      sweep.unverifiedCases.length ? `${sweep.unverifiedCases.length} case(s) could not be verified` : "",
    ]
      .filter(Boolean)
      .join(", ");
    warnLine(
      `[custody] EVIDENCE INTEGRITY ALERT — ${problems} across ${sweep.problemCases.length + sweep.unverifiedCases.length} case(s): ${[...sweep.problemCases, ...sweep.unverifiedCases].map((c) => c.caseId).join(", ")}`,
    );
    // One notification per affected case, so it lands in that case's feed where an analyst will
    // see it rather than in a global channel nobody is watching. Fully guarded, like onSynth
    // below: notifications are a side channel and must never break the sweep.
    try {
      const perCase = [
        ...sweep.problemCases.map((problem) => ({
          caseId: problem.caseId,
          lines: [
            `${problem.mismatches.length} artifact(s) failed verification, ${problem.chainBreaks.length} custody-log chain break(s).`,
            ...problem.mismatches.slice(0, 5).map((m) => `${m.reason}: ${m.artifactPath}`),
          ],
        })),
        // #3241: a case the sweep could not verify at all is a problem, not a clean result.
        ...sweep.unverifiedCases.map((u) => ({
          caseId: u.caseId,
          lines: [`custody could not be verified: ${u.error}`],
        })),
      ];
      for (const { caseId, lines } of perCase) {
        const url = `${dashboardBaseUrl}/dashboard?caseId=${encodeURIComponent(caseId)}`;
        const event = milestoneEvent(caseId, "Evidence integrity check FAILED", lines, sweep.finishedAt);
        notifier
          .dispatch({ ...event, url })
          .catch((err) => logLine(`[notify] dispatch error: ${(err as Error).message}`));
      }
    } catch (err) {
      logLine(`[custody] integrity alert dispatch error: ${(err as Error).message}`);
    }
  });
  if (integrityConfig.intervalMs > 0) {
    const integrityTimer = setInterval(() => {
      void integrityMonitor.runSweepIfIdle();
    }, integrityConfig.intervalMs);
    integrityTimer.unref();
    // A first sweep shortly after boot, so Diagnostics reports a real answer instead of "not
    // verified yet" for a whole interval. Delayed rather than inline: re-hashing every artifact
    // must not sit in the startup path.
    const firstSweep = setTimeout(() => {
      void integrityMonitor.runSweepIfIdle();
    }, INITIAL_INTEGRITY_SWEEP_DELAY_MS);
    firstSweep.unref();
    logLine(`[custody] all-cases evidence integrity sweep every ${integrityConfig.intervalMs / 1000}s`);
  }
  if (integrityConfig.onOpenThrottleMs > 0) {
    logLine(
      `[custody] cases verified on open (re-checked after ${integrityConfig.onOpenThrottleMs / 1000}s)`,
    );
  }

  return { backupManager, integrityMonitor };
}

export interface PostListenDeps {
  store: CaseStore;
  demoMode: boolean;
  /** The server sets: the startup fleet refresh runs once per set that has Velociraptor, and the
   * demo case is linked to the default set. */
  serverSets: Pick<ServerSetStore, "list"> & Partial<Pick<ServerSetStore, "linkToDefault">>;
  serverClients: ServerClients;
  clientInventoryFor: (setId: string) => VelociraptorClientStore;
  updateCheckStore: UpdateCheckStore;
  updateRepo: string;
  /** SIEM audit export (#929). Absent → the feature is off and nothing is resumed. */
  auditExporter?: AuditExporter;
  /** Cloud collect job recovery (#2308; live collection registers its steps). Skipped on the demo. */
  cloudCollectRecoverers?: readonly CloudCollectRecoverer[];
  /** SO-CRATES jobs a restart left unfinished (#2408): resume or mark interrupted. Skipped on the demo. */
  socratesRecovery?: () => Promise<void>;
  /** #2891: re-grade the rows a crash or a failed tagger left waiting (composition/ungradedRecovery.ts). */
  regradeUngraded?: () => Promise<void>;
  /** Records the demo case's chain of custody after each demo-mode reseed (#3022). */
  custodyStore?: CustodyStore;
  /** #3784: the route options, to clear the state that outlived a case whose delete a crash
   * interrupted. Absent → the tombstone is still removed, with no state to clear. */
  appOptions?: AppOptions;
}

/**
 * #3784: a delete killed mid-rm leaves its tombstone under .deleting/ — finished here, once. A case
 * folder with no case.json and no tombstone (a crash before the fix) is only named, never removed.
 */
function finishCaseDeletes(store: CaseStore, clear: (caseId: string) => Promise<void>): void {
  void finishInterruptedDeletes(store, clear, (id, e) =>
    warnLine(`[delete] could not finish the interrupted delete of case=${id}: ${e.message}`),
  )
    .then((n) => {
      if (n > 0) logLine(`[delete] finished ${n} interrupted case delete(s)`);
      return findLegacyOrphanFolders(store.casesRoot);
    })
    .then((orphans) => {
      for (const path of orphans)
        warnLine(
          `[delete] ${path} has files but no case.json — it looks like an interrupted delete; it is not listed as a case and was left on disk`,
        );
    })
    .catch((e: unknown) => warnLine(`[delete] interrupted-delete check failed: ${(e as Error).message}`));
}

/**
 * The startup work that must wait until the server is listening — because it reaches OUT (to
 * Velociraptor, to GitHub, to a SIEM collector) or writes a case, and neither should sit in the
 * path that gets the port bound. All of them are best-effort and every timer is .unref()'d.
 */
export function startPostListenTasks({
  store,
  demoMode,
  serverSets,
  serverClients,
  clientInventoryFor,
  updateCheckStore,
  updateRepo,
  auditExporter,
  cloudCollectRecoverers = [],
  socratesRecovery,
  regradeUngraded,
  custodyStore,
  appOptions,
}: PostListenDeps): void {
  void startCloudCollectRecovery({ demoMode, recoverers: cloudCollectRecoverers, log: logLine });
  finishCaseDeletes(store, async (id) => {
    if (appOptions)
      await clearStateOutlivingCase({ store, options: appOptions, serverLogger: getServerLogger() }, id);
  });
  // #2858: cases created before ids were recorded at create get recorded now, so removing one of their
  // folders by hand cannot free its number for the New Case wizard.
  void store
    .rememberExistingCaseIds()
    .catch((e) => warnLine(`[cases] could not record the existing case ids: ${(e as Error).message}`));
  // It never rejects; the catch is a guard. Not skipped on the demo: it only grades a case's own rows.
  if (regradeUngraded)
    void regradeUngraded().catch((e) =>
      warnLine(`[import] start-up re-grade failed: ${(e as Error).message}`),
    );
  // SO-CRATES does not run on the public demo, and a leftover job there must not be picked up.
  if (socratesRecovery && !demoMode)
    void socratesRecovery().catch((e) =>
      warnLine(`[socrates] startup recovery failed: ${(e as Error).message}`),
    );

  // Demo mode: seed the demo case immediately on startup so it's always present, then reset it
  // on a fixed interval so visitor edits don't accumulate. Best-effort — a seed failure is logged
  // but never fatal. The timer is .unref()'d so it doesn't block a clean process exit.
  if (demoMode) {
    const resetHours = Math.max(1, Number(process.env.DFIR_DEMO_RESET_HOURS) || 1);
    const seedDemo = (): void => {
      // Through the seed slot (#1855): the reset is a new incarnation, and old work is shut out.
      const reseed = (_isNew: boolean, generation: string) =>
        seedDemoCase(store.casesRoot, { force: true, generation });
      void seedDemoWithCustody(store, custodyStore, DEMO_CASE_ID_DEFAULT, reseed) // custody: #3022
        .then((r) => {
          serverSets.linkToDefault?.(DEMO_CASE_ID_DEFAULT, { keepExisting: true });
          if (r.custodyError) warnLine(`[demo] demo case custody was not recorded: ${r.custodyError}`);
          logLine(
            `[demo] demo case seeded — ${r.stats.events} events, ${r.stats.findings} findings, ${r.stats.iocs} IOCs`,
          );
        })
        .catch((e) => logLine(`[demo] demo case seed failed: ${(e as Error).message}`));
    };
    seedDemo();
    const t = setInterval(seedDemo, resetHours * 60 * 60 * 1000);
    t.unref();
    logLine(`[demo] demo mode active — writes blocked, case resets every ${resetHours}h`);
  }

  // Snapshot each server set's enrolled Velociraptor fleet into that set's client inventory at
  // startup (#70), so a single-endpoint collection can resolve a host → client_id from the file.
  refreshFleetInventories(serverSets, serverClients, clientInventoryFor);

  // Opt-in update check (issue #127): when enabled (and not env-locked), check GitHub at most
  // once / 24h on startup and on a daily timer. Best-effort, never blocks startup, never throws.
  void (async () => {
    const stored = (await updateCheckStore.load()).enabled;
    const mode = resolveUpdateMode(process.env.DFIR_UPDATE_CHECK, stored);
    if (!mode.enabled || mode.locked) return;
    const runIfStale = async () => {
      const prev = (await updateCheckStore.load()).result;
      if (prev && !prev.error && Date.now() - prev.checkedAt < UPDATE_CHECK_THROTTLE_MS) return;
      await performUpdateCheck({
        store: updateCheckStore,
        repo: updateRepo,
        fetchFn: fetch,
        now: Date.now(),
      });
      logLine(`[update] checked ${updateRepo} for a newer release`);
    };
    await runIfStale().catch((e) => warnLine(`[update] check failed: ${(e as Error).message}`));
    const timer = setInterval(() => {
      void runIfStale().catch(() => {});
    }, UPDATE_CHECK_THROTTLE_MS);
    timer.unref?.();
  })();
  // Sigma rule update check (#2204): only when DFIR_SIGMA_UPDATE_CHECK=on, once at startup. It records
  // a "new release available" notice for Settings → Sigma rules and logs it; it never installs.
  void startupSigmaUpdateCheck(fetch).catch((e) =>
    warnLine(`[sigma] update check failed: ${(e as Error).message}`),
  );
  // Rule pack update check (#2349): only when DFIR_RULE_PACK_UPDATE_CHECK=on, once at startup, never
  // in demo. A notice for Content tagger → Rule pack and a log line; it never installs.
  void startupRulePackCheck(fetch, demoMode).catch((e) =>
    warnLine(`[rule-pack] update check failed: ${(e as Error).message}`),
  );
  // SIEM audit export (#929): deliver whatever was still pending when this process last stopped.
  //
  // The delivery position only advances after a collector accepts a batch, so a crash or an outage
  // leaves it behind on purpose — the records are re-sent rather than skipped. But the only other
  // thing that drains a case is its own next activity-log append, and a case that has gone quiet
  // (or been closed) never gets one. Without this, "it re-sends after a restart" was true of the
  // mechanism and false of the product.
  if (auditExporter) {
    void auditExporter
      .resume()
      .then((results) => {
        const failed = results.filter((r) => !r.ok);
        if (failed.length) {
          warnLine(
            `[audit-export] resume: ${failed.length} destination/case pair(s) still undelivered — ${failed[0].error ?? "send failed"}`,
          );
        }
      })
      .catch((e) => warnLine(`[audit-export] resume failed: ${(e as Error).message}`));
  }
}

// RETRY WITH BACKOFF, per set: if a Velociraptor server is down when the companion boots (a common
// ordering), keep retrying for a while so its inventory self-heals once it comes up — the analyst
// shouldn't have to restart the companion (Settings → Velociraptor → Reconnect also forces it).
// Best-effort; timers .unref() so they never block exit. Live monitors self-heal on their own poll
// timers, so this only covers the inventories.
function refreshFleetInventories(
  serverSets: Pick<ServerSetStore, "list">,
  serverClients: ServerClients,
  clientInventoryFor: (setId: string) => VelociraptorClientStore,
): void {
  let ids: string[];
  try {
    ids = serverSets.list().flatMap((set) => (set.velociraptor?.apiConfigPath ? [set.id] : []));
  } catch (e) {
    warnLine(`[velociraptor] startup inventory refresh skipped: ${(e as Error).message}`);
    return;
  }
  const backoffMs = [0, 30_000, 60_000, 120_000, 300_000, 600_000]; // ~18 min of attempts
  for (const setId of ids) {
    // Resolved again on every attempt: an edited set retries against its new server, and a set that
    // was deleted or lost its Velociraptor stops retrying.
    const attempt = (i: number): void => {
      const r = serverClients.forSet(setId);
      const client = r.ok ? r.servers.velociraptor : undefined;
      if (!r.ok || !client) return;
      const label = `server set '${r.servers.setName}'`;
      client
        .listClientSnapshot()
        .then((s) => clientInventoryFor(setId).save(s.clients, new Date().toISOString(), s.truncated))
        .then((inv) => {
          const cut = inv.truncated ? " (list cut at the row limit)" : ""; // #2887
          logLine(`[velociraptor] ${label} inventory: ${inv.clients.length} enrolled client(s)${cut}`);
        })
        .catch((e) => {
          const next = i + 1;
          if (next < backoffMs.length) {
            logLine(
              `[velociraptor] ${label} startup inventory refresh failed (${(e as Error).message}) — retrying in ${backoffMs[next] / 1000}s`,
            );
            const t = setTimeout(() => attempt(next), backoffMs[next]);
            t.unref?.();
          } else {
            logLine(
              `[velociraptor] ${label} startup inventory refresh still failing — use Settings → Velociraptor → Reconnect once the server is up`,
            );
          }
        });
    };
    attempt(0);
  }
}
