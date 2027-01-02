import { preserveUnlessRead } from "../storage/preserveUnlessRead.js";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { StateLock } from "./stateLock.js";
import type { Severity } from "./stateTypes.js";
import { replaceStateFile } from "../storage/lenientRows.js";

// Per-case record of live Velociraptor CLIENT_EVENT monitors (#84). Each monitor watches one client
// monitoring artifact (e.g. Windows.Events.ProcessCreation) on one endpoint; the server polls it on an
// interval and feeds new rows into the push/import pipeline. The `cursor` (last-seen event epoch) is
// persisted here so a server restart (the project's #1 gotcha) resumes WITHOUT re-ingesting old events.
// MULTIPLE monitors per case are supported (a list keyed by id). NOT part of InvestigationState, and
// excluded from the snapshot allowlist (machine/transient, like velo-hunt).

export type VeloMonitorStatus = "active" | "stopped" | "error";

/** A poll window that was still over the row limit after splitting (#3819). Epoch seconds. */
export interface VeloMonitorTruncation {
  windowStart: number;
  windowEnd: number;
  limit: number; // rows kept = the row limit the read was cut at; for "bytes", the byte limit
  at: string; // ISO of the poll that cut it
  // Which limit the one-second window was over (#3821). Missing = "rows" (stored before #3821). A
  // "bytes" window imported nothing: the read was stopped at the output cap, so the second is skipped.
  reason?: "rows" | "bytes";
}

export interface VeloMonitor {
  id: string; // stable id = clientId__artifact, so re-adding the same pair refreshes it
  clientId: string; // Velociraptor client id (C....), or "*" for the all-clients sentinel
  allClients?: boolean; // true = watch this artifact across EVERY enrolled client (clientId = "*")
  hostname?: string; // display name resolved from the inventory (optional; "all clients" when allClients)
  artifact: string; // CLIENT_EVENT artifact name (Windows.Events.ProcessCreation, …)
  pollSeconds: number; // poll interval (clamped at the route)
  cursor: number; // last-seen event time, epoch SECONDS (0 = start from first poll's window)
  status: VeloMonitorStatus;
  minSeverity?: Severity; // optional import floor (keeps low-value telemetry out)
  createdAt: string; // ISO
  lastPolledAt?: string; // ISO of the last poll attempt
  lastEventAt?: string; // ISO of the last poll that actually ingested rows
  addedEvents?: number; // cumulative forensic events ingested by this monitor
  polls?: number; // cumulative poll count
  lastError?: string; // last poll error (cleared on the next success)
  // #3819: a one-second window still held more rows than the row limit, so only the first `limit`
  // rows of it were imported. Cleared by the next poll that is not cut.
  truncatedWarning?: VeloMonitorTruncation;
  // Whether starting this monitor put its artifact in Velociraptor's Client Monitoring table ("added")
  // or found it there ("present") (#1409). Deleting the last monitor for an "added" artifact removes it.
  veloTableEntry?: "added" | "present";
}

// Cap retained monitors per case so the side file stays small.
const MAX_MONITORS = 24;

// Build the stable id for a (client, artifact) pair — re-adding the same pair updates in place rather
// than spawning a duplicate poller.
export function monitorId(clientId: string, artifact: string): string {
  return `${clientId}__${artifact}`;
}

// Serializes a case's list->modify->save section on the monitor file (follow-up to #682). A lost
// upsert leaves a monitor armed on the server with no local record, so nothing can later stop it.
const veloMonitorLock = new StateLock();

export class VeloMonitorStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "velo-monitor.json");
  }

  // All monitors for the case (insertion order). [] when the file is missing/malformed (never throws).
  async list(caseId: string): Promise<VeloMonitor[]> {
    try {
      const parsed = JSON.parse(await readFile(this.path(caseId), "utf8")) as unknown;
      if (Array.isArray(parsed))
        return parsed.filter((m): m is VeloMonitor => !!m && typeof (m as VeloMonitor).id === "string");
      return [];
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  async get(caseId: string, id: string): Promise<VeloMonitor | null> {
    return (await this.list(caseId)).find((m) => m.id === id) ?? null;
  }

  // Add a new monitor (appended) or update an existing one in place (matched by id), capping history.
  upsert(caseId: string, monitor: VeloMonitor): Promise<VeloMonitor> {
    return veloMonitorLock.runExclusive(caseId, async () => {
      const monitors = await this.list(caseId);
      const idx = monitors.findIndex((m) => m.id === monitor.id);
      const next =
        idx >= 0
          ? monitors.map((m, i) => (i === idx ? monitor : m))
          : [...monitors, monitor].slice(-MAX_MONITORS);
      await preserveUnlessRead(this.path(caseId), monitors);
      await replaceStateFile(this.path(caseId), JSON.stringify(next, null, 2), Array.isArray);
      return monitor;
    });
  }

  /**
   * Read-modify-write ONE row under the case lock (#2403). `fn` gets the row as stored NOW and returns
   * the row to write, or null to leave the file untouched. Never creates a row: a row deleted while
   * the caller was waiting on the network stays deleted. Resolves to the stored row (null if absent).
   */
  update(
    caseId: string,
    id: string,
    fn: (current: VeloMonitor) => VeloMonitor | null,
  ): Promise<VeloMonitor | null> {
    return veloMonitorLock.runExclusive(caseId, async () => {
      const monitors = await this.list(caseId);
      const idx = monitors.findIndex((x) => x.id === id);
      if (idx < 0) return null;
      const next = fn(monitors[idx]);
      if (!next) return monitors[idx];
      const written = { ...next, id };
      await preserveUnlessRead(this.path(caseId), monitors);
      await replaceStateFile(
        this.path(caseId),
        JSON.stringify(
          monitors.map((x, i) => (i === idx ? written : x)),
          null,
          2,
        ),
        Array.isArray,
      );
      return written;
    });
  }

  remove(caseId: string, id: string): Promise<void> {
    return veloMonitorLock.runExclusive(caseId, async () => {
      const monitors = await this.list(caseId);
      const next = monitors.filter((m) => m.id !== id);
      if (next.length !== monitors.length) {
        await preserveUnlessRead(this.path(caseId), monitors);
        await replaceStateFile(this.path(caseId), JSON.stringify(next, null, 2), Array.isArray);
      }
    });
  }
}
