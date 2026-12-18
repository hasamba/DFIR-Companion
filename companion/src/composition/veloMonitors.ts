/**
 * Live Velociraptor CLIENT_EVENT monitors (#84): per-case pollers that stream a client monitoring
 * artifact's new rows into the import pipeline. Lifted out of createApp by #416; the timer
 * behaviour is pinned by tests/server/timerLifecycle.test.ts.
 *
 * setTimeout PER MONITOR, NOT setInterval. A poll that runs long must not overlap itself — the
 * cursor is advanced by the poll, so two in flight would read the same window twice. Each tick
 * schedules the next one at the end, which also means a monitor that is stopped or deleted mid-poll
 * simply never re-arms.
 *
 * TIMERS ARE LOST ON RESTART, BY DESIGN. The monitors themselves are persisted, cursor and all, so
 * `resumeMonitors()` re-arms them at startup and streaming picks up exactly where it left off
 * without re-ingesting. Every timer is .unref()'d so a pending poll never blocks process exit.
 */
import type { CaseStore } from "../storage/caseStore.js";
import type { AppOptions } from "./appOptions.js";
import { monitorId, type VeloMonitor } from "../analysis/veloMonitorStore.js";
import {
  pollMonitorOnce,
  mergePolledMonitor,
  monitorArtifactMap,
  isBehindNow,
  type PollDeps,
} from "../integrations/velociraptor/monitorPoller.js";
import { logMonitorTruncation } from "./veloMonitorTruncation.js";
import { VeloOutputLimitError } from "../integrations/velociraptor/velociraptorApi.js";
import {
  ensureClientMonitoring,
  isClientMonitoringEnabled,
  releaseClientMonitoring,
} from "../integrations/velociraptor/clientMonitoringTable.js";
import type { Severity } from "../analysis/stateTypes.js";
import { logLine } from "../logging/serverLogger.js";
import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import { emitImportDebug } from "../routes/importDebugEmit.js";
import { generationOf, runInCaseScope } from "../storage/caseIncarnation.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import { unavailableServerClients } from "./serverSetClients.js";
import { caseSetIdOf, createTickVelo, requireCaseVelo } from "./veloCaseClient.js";
import { statusFromStore } from "../analysis/caseIngestAdmission.js";

// #3804: a monitor of a closed or archived case is held — no read, no import, no monitor write, and
// the cursor stays put — so the first tick after a reopen collects what arrived while it was closed.
const isFrozenStatus = (status: string | undefined) => status === "closed" || status === "archived";

// #3819: the delay before the next poll when the last one read only part of its window (the backlog
// after a reopen, or a burst over the row limit) — the 5 s floor of the normal interval clamp.
const CATCH_UP_SECONDS = 5;

export interface VeloMonitorsDeps {
  store: CaseStore;
  options: AppOptions;
  ingestStreamed: (
    caseId: string,
    kind: string,
    text: string,
    originalName: string,
    minSeverity?: Severity,
    provenance?: undefined,
    assetHost?: undefined,
    modelCall?: undefined,
    debug?: ImportDebugRecorder, // this poll's import-debug recorder (#1736)
  ) => Promise<{ storedName: string; addedEvents: number; addedIocs: number; analyzed: boolean }>;
}

export interface VeloMonitors {
  /** Snapshot one server set's enrolled fleet into its client inventory (#70). Returns the count. */
  refreshVeloClients(setId: string): Promise<number>;
  createVeloMonitor(
    caseId: string,
    spec: {
      clientId: string;
      artifact: string;
      pollSeconds: number;
      hostname?: string;
      minSeverity?: Severity;
      allClients?: boolean;
      /** true = the artifact was just read from Velociraptor's monitoring table; skip the enable step. */
      alreadyEnabled?: boolean;
    },
  ): Promise<VeloMonitor>;
  scheduleVeloMonitor(caseId: string, monitor: VeloMonitor): void;
  pollVeloMonitor(caseId: string, id: string): Promise<void>;
  stopVeloMonitorTimer(caseId: string, id: string): void;
  /**
   * Re-verify that the monitor's artifact is still in Velociraptor's Client Monitoring table (#1409).
   * Returns the monitor unchanged when it is; otherwise persists + returns it as errored with a
   * plain-language lastError so the dashboard stops showing a green light over a silent stream.
   */
  verifyVeloMonitorEnabled(caseId: string, monitor: VeloMonitor): Promise<VeloMonitor>;
  /**
   * Remove a monitor and, when the companion enabled its artifact and no other monitor in any case
   * still uses it, take the artifact back out of Velociraptor's Client Monitoring table (#1409).
   */
  deleteVeloMonitor(caseId: string, id: string): Promise<void>;
  /** Re-arm every non-stopped monitor across all cases (called once at startup). */
  resumeVeloMonitors(): Promise<void>;
}

export function createVeloMonitors({ store, options, ingestStreamed }: VeloMonitorsDeps): VeloMonitors {
  // Per-monitor self-rescheduling timers, keyed by (case, generation, monitor id) (#1866): a
  // deleted case's poll chain never re-arms, cancels or reads a same-id successor's monitor timer,
  // and the delete clears the old case's timers.
  const timers = new CaseKeyedMap<NodeJS.Timeout>(
    () => store.casesRoot,
    (timer) => clearTimeout(timer),
  );

  // The poll in flight per (case, generation, monitor) (#2403). "Poll now" pressed while a timer poll
  // is reading — or the timer firing during a "Poll now" — joins the running poll instead of reading
  // the same cursor window a second time.
  const inFlight = new CaseKeyedMap<Promise<void>>(() => store.casesRoot);

  const serverClients = () => options.serverClients ?? unavailableServerClients;
  // Every tick resolves the case's set again, so a set edit applies on the next poll.
  const tickVelo = createTickVelo(serverClients, logLine, "velo-monitor");
  const statusOf = statusFromStore(store);
  // Monitors currently held on a frozen case, so the hold is logged once and not on every tick.
  const heldLogged = new CaseKeyedMap<true>(() => store.casesRoot);

  // True (and the timer re-armed) when the case is closed or archived and this tick must do nothing.
  async function holdIfFrozen(caseId: string, monitor: VeloMonitor): Promise<boolean> {
    const status = await statusOf(caseId);
    if (!isFrozenStatus(status)) {
      heldLogged.delete(caseId, monitor.id);
      return false;
    }
    if (!heldLogged.get(caseId, monitor.id)) {
      heldLogged.set(caseId, true, monitor.id);
      logLine(
        `[velo-monitor] ${monitor.artifact} on case ${caseId} held: case is ${status} — collects after reopen`,
      );
    }
    if (timers.has(caseId, monitor.id)) scheduleVeloMonitor(caseId, monitor);
    return true;
  }

  async function refreshVeloClients(setId: string): Promise<number> {
    const r = serverClients().forSet(setId);
    const client = r.ok ? r.servers.velociraptor : undefined;
    if (!client || !options.clientInventoryFor) return 0;
    const { clients, truncated } = await client.listClientSnapshot();
    await options.clientInventoryFor(setId).save(clients, new Date().toISOString(), truncated);
    logLine(
      `[velociraptor] client inventory refreshed — ${clients.length} enrolled client(s)${truncated ? " (list cut at the row limit)" : ""}`,
    );
    return clients.length;
  }

  // The ingest step a poll hands its rows to: wrap them as a Velociraptor artifact-map and run the
  // shared streamed-ingest path; return how many forensic events it added (for the running stat).
  async function ingestMonitorRows(caseId: string, monitor: VeloMonitor, rows: unknown[]): Promise<number> {
    const json = monitorArtifactMap(monitor.artifact, rows);
    const shortHost = (monitor.hostname || monitor.clientId)
      .split(".")[0]
      .replace(/[^\w.\-]+/g, "_")
      .slice(0, 40);
    const filename = `velo-monitor_${monitor.artifact}_${shortHost}.json`;
    // Each poll's batch is its own import attempt (#1736). A monitor has no failure ring of its own
    // (pollMonitorOnce records the error on the monitor), so the failed line is written here.
    const debug = createImportDebugRecorder();
    try {
      const r = await ingestStreamed(
        caseId,
        "velociraptor",
        json,
        filename,
        monitor.minSeverity,
        undefined,
        undefined,
        undefined,
        debug,
      );
      return r.addedEvents;
    } catch (err) {
      emitImportDebug(caseId, debug, "failed");
      throw err;
    }
  }

  // One poll cycle for a monitor: load it, poll (pure pollMonitorOnce), persist the updated monitor,
  // broadcast, and reschedule the next tick (unless it was removed/stopped). Never throws.
  function pollVeloMonitor(caseId: string, id: string): Promise<void> {
    const running = inFlight.get(caseId, id);
    if (running) return running;
    const run = pollVeloMonitorOnce(caseId, id).finally(() => {
      if (inFlight.get(caseId, id) === run) inFlight.delete(caseId, id);
    });
    inFlight.set(caseId, run, id);
    return run;
  }

  async function pollVeloMonitorOnce(caseId: string, id: string): Promise<void> {
    const monStore = options.veloMonitorStore;
    if (!monStore) {
      timers.delete(caseId, id);
      return;
    }
    let monitor: VeloMonitor | null = null;
    try {
      monitor = await monStore.get(caseId, id);
    } catch {
      /* treat as gone */
    }
    if (!monitor || monitor.status === "stopped") {
      timers.delete(caseId, id);
      return;
    }
    // No client for this case right now (set deleted, edited, or without Velociraptor): skip this
    // tick and keep the monitor armed, so it resumes once the set is fixed.
    const client = tickVelo(caseId);
    if (!client) {
      if (timers.has(caseId, id)) scheduleVeloMonitor(caseId, monitor);
      return;
    }

    if (await holdIfFrozen(caseId, monitor)) return;

    // A close that lands during the network read: drop this window unimported, keep the cursor, and
    // let the tick after a reopen read it again. An import already running when the close lands
    // still finishes ("a running import still finishes").
    let held = false;
    let imported = false;
    const nowEpoch = Math.floor(Date.now() / 1000);
    const deps: PollDeps = {
      // #3819: keep the row-limit flag, so an over-limit window is split instead of skipped.
      // #3821: a read over the output byte limit is split the same way; any other error still fails.
      read: async (clientId, artifact, start, end) => {
        try {
          const r = await client.monitorResults(clientId, artifact, start, end);
          return { rows: r.rows, truncated: r.truncated === true };
        } catch (err) {
          if (!(err instanceof VeloOutputLimitError)) throw err;
          return { rows: [], truncated: true, overBytes: true, limitBytes: err.limitBytes };
        }
      },
      ingest: async (m, rows) => {
        if (isFrozenStatus(await statusOf(caseId))) {
          held = true;
          throw new Error("case closed during the poll — held until reopen");
        }
        imported = true;
        return ingestMonitorRows(caseId, m, rows);
      },
      now: () => nowEpoch,
      defaultLookbackSeconds: monitor.pollSeconds,
      log: logLine,
    };
    const before = monitor;
    const polled = await pollMonitorOnce(before, deps);
    // Review of #3821: a poll with nothing to import (a byte-limit slice skipped with zero rows) never
    // reaches the ingest check, so a close during its read is caught here. A poll whose import ran
    // still records its cursor, so the rows are not imported twice after a reopen.
    if (!held && !imported && isFrozenStatus(await statusOf(caseId))) held = true;
    if (held) {
      await holdIfFrozen(caseId, before);
      return;
    }
    // #2403: merged onto the row as stored NOW. A stop pressed during the poll stays a stop, and a
    // monitor deleted during it is not written back.
    let stored: VeloMonitor | null = polled;
    try {
      stored = await monStore.update(caseId, id, (cur) => mergePolledMonitor(cur, before, polled));
    } catch {
      /* best-effort */
    }
    if (polled.truncatedWarning && polled.truncatedWarning !== before.truncatedWarning)
      logMonitorTruncation(options, caseId, polled, polled.truncatedWarning);
    options.onVeloMonitor?.(caseId);
    // Reschedule only if it's still meant to run (a concurrent stop/delete clears the timer below). A
    // poll that read only part of its window (#3819) catches up at the shortest interval.
    if (stored && stored.status !== "stopped" && timers.has(caseId, id))
      scheduleVeloMonitor(caseId, stored, isBehindNow(polled, nowEpoch) ? CATCH_UP_SECONDS : undefined);
  }

  // Arm (or re-arm) a monitor's timer for one poll interval out. Clears any existing timer first so
  // start is idempotent. Clamped 5s..1h so a bad value can't busy-loop or stall forever.
  function scheduleVeloMonitor(caseId: string, monitor: VeloMonitor, delaySeconds?: number): void {
    const existing = timers.get(caseId, monitor.id);
    if (existing) clearTimeout(existing);
    const seconds = Math.min(3600, Math.max(5, Math.floor(delaySeconds ?? monitor.pollSeconds) || 30));
    // #1855: the chain of polls runs as work of the case incarnation that armed it.
    const poll = () => void pollVeloMonitor(caseId, monitor.id);
    const timer = runInCaseScope(store.casesRoot, caseId, () => setTimeout(poll, seconds * 1000));
    timer.unref?.();
    timers.set(caseId, timer, monitor.id);
  }

  function stopVeloMonitorTimer(caseId: string, id: string): void {
    const timer = timers.get(caseId, id);
    if (timer) clearTimeout(timer);
    timers.delete(caseId, id);
  }

  // Re-arm timers for every active monitor across all cases (called once at startup so monitoring
  // survives the #1-gotcha restart). Best-effort — a single bad case must not abort the sweep.
  async function resumeVeloMonitors(): Promise<void> {
    const monStore = options.veloMonitorStore;
    if (!monStore) return;
    let cases: Awaited<ReturnType<typeof store.listCases>> = [];
    try {
      cases = await store.listCases();
    } catch {
      return;
    }
    let resumed = 0;
    for (const c of cases) {
      try {
        // #1866: armed as work of the incarnation just listed, not of whichever exists later.
        const monitors = await monStore.list(c.caseId);
        for (const m of monitors) {
          if (m.status !== "stopped") {
            runInCaseScope(
              store.casesRoot,
              c.caseId,
              () => scheduleVeloMonitor(c.caseId, m),
              generationOf(c),
            );
            resumed++;
          }
        }
      } catch {
        /* skip this case */
      }
    }
    if (resumed > 0)
      logLine(`[velo-monitor] resumed ${resumed} live monitor(s) across ${cases.length} case(s)`);
  }

  // Build + persist + schedule one monitor (shared by the manual start route and the auto-monitor
  // route). `clientId` is a real client (`C....`) or the ALL_CLIENTS sentinel (`*`) for every endpoint.
  // Idempotent per (clientId, artifact): re-arming keeps the existing cursor so events aren't re-ingested;
  // a brand-new monitor starts at "now" (no history backfill). Returns the persisted monitor.
  async function createVeloMonitor(
    caseId: string,
    spec: {
      clientId: string;
      artifact: string;
      pollSeconds: number;
      hostname?: string;
      minSeverity?: Severity;
      allClients?: boolean;
      alreadyEnabled?: boolean;
    },
  ): Promise<VeloMonitor> {
    const monStore = options.veloMonitorStore!;
    const { client, setId } = requireCaseVelo(serverClients(), caseId); // one resolve for both
    const nowEpoch = Math.floor(Date.now() / 1000);
    const id = monitorId(spec.clientId, spec.artifact);
    const existing = await monStore.get(caseId, id);
    // Put the artifact in Velociraptor's Client Monitoring table first (#1409): a monitor for an
    // artifact no client collects polls an empty stream forever while looking healthy. Throws (so the
    // route answers 502 and nothing is persisted) when the table does not take it. A re-armed monitor
    // keeps its "added" mark so the delete path still knows the companion owns the entry.
    const ensured = spec.alreadyEnabled ? "present" : await ensureClientMonitoring(client, spec.artifact);
    // "present" because ANOTHER companion monitor put it there → this one inherits the "added" mark, so
    // the entry is still released once the last monitor for the artifact is deleted.
    const veloTableEntry =
      ensured === "present" &&
      (await someMonitor(setId, (m) => m.artifact === spec.artifact && m.veloTableEntry === "added"))
        ? "added"
        : ensured;
    const monitor: VeloMonitor = {
      id,
      clientId: spec.clientId,
      artifact: spec.artifact,
      pollSeconds: spec.pollSeconds,
      allClients: spec.allClients || undefined,
      hostname: spec.allClients ? spec.hostname || "all clients" : spec.hostname,
      cursor: existing?.cursor && existing.cursor > 0 ? existing.cursor : nowEpoch,
      status: "active",
      minSeverity: spec.minSeverity,
      createdAt: existing?.createdAt ?? new Date().toISOString(),
      addedEvents: existing?.addedEvents ?? 0,
      polls: existing?.polls ?? 0,
      veloTableEntry: existing?.veloTableEntry === "added" ? "added" : veloTableEntry,
    };
    // #2403: a poll may have committed while the table was being checked. Keep its progress — the
    // cursor never moves back and the counters are the stored ones — so nothing is read twice.
    const written = await monStore.update(caseId, id, (cur) => ({
      ...monitor,
      cursor: Math.max(cur.cursor || 0, monitor.cursor),
      addedEvents: cur.addedEvents ?? monitor.addedEvents,
      polls: cur.polls ?? monitor.polls,
      lastPolledAt: cur.lastPolledAt,
      lastEventAt: cur.lastEventAt,
    }));
    if (!written) await monStore.upsert(caseId, monitor);
    scheduleVeloMonitor(caseId, written ?? monitor);
    options.onVeloMonitor?.(caseId);
    logLine(
      `[velo-monitor] started ${spec.artifact} on ${monitor.hostname || spec.clientId} (every ${spec.pollSeconds}s) for case ${caseId}` +
        (veloTableEntry === "added" ? " — enabled it in Velociraptor's Client Monitoring table" : ""),
    );
    return written ?? monitor;
  }

  async function verifyVeloMonitorEnabled(caseId: string, monitor: VeloMonitor): Promise<VeloMonitor> {
    const client = tickVelo(caseId);
    const monStore = options.veloMonitorStore;
    if (!client || !monStore) return monitor;
    if (await isClientMonitoringEnabled(client, monitor.artifact)) return monitor;
    const flagged: VeloMonitor = {
      ...monitor,
      status: "error",
      lastError: `${monitor.artifact} is no longer enabled in Velociraptor → Client Monitoring — no client is collecting it. Start the monitor again to re-enable it.`,
    };
    // #2403: onto the row as stored after the table check — a monitor stopped or deleted meanwhile
    // is not turned back into a live (resumable) one.
    const stored = await monStore.update(caseId, monitor.id, (cur) =>
      cur.status === "stopped" ? null : { ...cur, status: "error", lastError: flagged.lastError },
    );
    options.onVeloMonitor?.(caseId);
    return stored ?? flagged;
  }

  // True when any persisted monitor of a case on the same server set matches — the cross-case view
  // the table needs, since one Velociraptor entry serves every case on that server.
  async function someMonitor(
    setId: string | undefined,
    match: (m: VeloMonitor) => boolean,
  ): Promise<boolean> {
    const monStore = options.veloMonitorStore!;
    for (const c of await store.listCases()) {
      if (caseSetIdOf(serverClients(), c.caseId) !== setId) continue;
      for (const m of await monStore.list(c.caseId)) if (match(m)) return true;
    }
    return false;
  }

  async function deleteVeloMonitor(caseId: string, id: string): Promise<void> {
    const monStore = options.veloMonitorStore!;
    const monitor = await monStore.get(caseId, id);
    stopVeloMonitorTimer(caseId, id);
    await monStore.remove(caseId, id);
    options.onVeloMonitor?.(caseId);
    if (!monitor || monitor.veloTableEntry !== "added") return;
    const client = tickVelo(caseId);
    if (!client) {
      // One line per monitor, so a change of server set can tell which entries stay on the old server.
      logLine(
        `[velo-monitor] monitor ${id} of case ${caseId} was not released: the case's server set does not resolve to a Velociraptor server`,
      );
      return;
    }
    // Another monitor (any case on this set; this one is already removed) still watches the artifact →
    // its entry stays.
    if (await someMonitor(caseSetIdOf(serverClients(), caseId), (m) => m.artifact === monitor.artifact))
      return;
    // Best-effort: the monitor is gone either way; a failed release is logged, not surfaced as a 5xx.
    try {
      await releaseClientMonitoring(client, monitor.artifact);
      logLine(`[velo-monitor] removed ${monitor.artifact} from Velociraptor's Client Monitoring table`);
    } catch (err) {
      logLine(
        `[velo-monitor] could not remove ${monitor.artifact} from Client Monitoring: ${(err as Error).message}`,
      );
    }
  }

  return {
    refreshVeloClients,
    createVeloMonitor,
    scheduleVeloMonitor,
    pollVeloMonitor,
    stopVeloMonitorTimer,
    verifyVeloMonitorEnabled,
    deleteVeloMonitor,
    resumeVeloMonitors,
  };
}
