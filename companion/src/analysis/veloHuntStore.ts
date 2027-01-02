import type { HuntUpstreamRecord } from "./bundleUpstream.js";
import { readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { StateLock } from "./stateLock.js";
import type { Severity } from "./stateTypes.js";
import type {
  HuntClientCounts,
  HuntReachedClient,
  HuntTarget,
  SkippedArtifact,
} from "../integrations/velociraptor/velociraptorApi.js";
import { replaceStateFile, isPlainObject } from "../storage/lenientRows.js";

// The per-case record of Velociraptor BUNDLE hunts: which bundle was launched, the returned hunt id,
// when results should be collected, and the outcome once they are. Persisted to a side file
// (`state/velo-hunt.json`) so a server restart (the project's #1 gotcha) doesn't strand a hunt — the
// dashboard still shows it and the analyst can "Collect now". NOT part of InvestigationState.
// MULTIPLE concurrent jobs per case are supported (a list keyed by huntId) — starting a second hunt
// while a first is still running no longer drops the first.

export type VeloHuntStatus =
  "running" | "collecting" | "imported" | "error" | "deleted" | "unreachable" | "cancelled";

/**
 * What the analyst asked for when they cancelled a running hunt from its job card:
 *   none   — stop tracking it here only; the hunt keeps running in Velociraptor.
 *   stop   — also stop the hunt in Velociraptor (its collected results stay there).
 *   delete — also delete the hunt and its collected results from Velociraptor.
 */
export type VeloHuntCancelAction = "none" | "stop" | "delete";

/** The record of a cancel. `serverError` is set when Velociraptor refused the stop / delete. */
export interface VeloHuntCancel {
  at: string; // ISO
  by?: string;
  action: VeloHuntCancelAction;
  // true from the cancel until Velociraptor answers the stop / delete. Still set later means the
  // companion restarted mid-call: whether the hunt was stopped is unknown.
  pending?: boolean;
  serverError?: string;
}

/**
 * Where a collect actually is while `status` is "collecting" (#770).
 *
 * "collecting" covers three very different waits, and the card used to render the same badge and no
 * text for all of them — so a normal queue wait looked identical to a hang. Reported, never inferred:
 *
 *   fetching  — reading result rows out of Velociraptor. Network-bound, no case writes yet.
 *   queued    — the rows are in hand and the collect is waiting for the case's import slot, i.e. for
 *               ANOTHER import to finish. Nothing is wrong; the analyst simply cannot tell without it.
 *   importing — holding the slot and writing. The long one on a large case.
 */
export type VeloCollectPhase = "fetching" | "queued" | "importing";

export interface VeloHuntJob {
  bundleId: string;
  // Set when this job was launched for a specific DwellWindow (the "Dwell-Time Triage" bundle
  // requires one). Bookkeeping only — VeloHuntStore itself is NOT in SNAPSHOT_STATE_FILES (it's
  // live-server-tied/transient); the durable window definition lives in DwellWindowStore.
  dwellWindowId?: string;
  bundleName: string;
  artifacts: string[];
  sources?: string[]; // named sources for a single-artifact fleet-hunt (Companion launchHunt → Pivot0…); collect reads `artifact/source`
  huntId: string;
  guiUrl?: string;
  launchedAt: string; // ISO
  waitMinutes: number;
  collectAt: string; // ISO — launchedAt + waitMinutes; when the auto-collect fires
  status: VeloHuntStatus;
  // Set while `status` is "collecting", cleared on the way out of it. A job that says "collecting"
  // with no phase was written by an older build, or stranded by a server that died mid-collect — the
  // persisted status is NOT authority on what is running (see composition/veloHunts.ts's header).
  collectPhase?: VeloCollectPhase;
  collectRows?: number; // rows this collect fetched from Velociraptor; known once the fetch finishes
  // The stored names of the uploaded reports the last collect imported, written before its import
  // section (#2852): their rows carry the report's own name, not the hunt's, so a recovery of an
  // interrupted or failed settle finds them only by these. Absent on older jobs and without uploads.
  importingUploads?: string[];
  // The import batch id the last collect's settle stamps its rows with, chosen and written in the same
  // write (#2888): a settle that failed or was cut off AFTER stamping leaves rows only this finds.
  // Dropped once the settle's demote has returned, so a restart never re-grades a graded batch.
  importingBatchId?: string;
  target?: HuntTarget;
  minSeverity?: Severity; // optional import floor chosen at run time (keeps low-value items out)
  timeoutSeconds?: number; // optional per-collection timeout used for this hunt (Velociraptor default 600s)
  expirySeconds?: number; // relative hunt expiry used at launch (seconds); default one hour
  filters?: Record<string, string>; // per-artifact VQL WHERE filters snapshotted from the bundle (applied at collect)
  superTimelineOnly?: boolean; // super-timeline-only routing, snapshotted from the bundle at launch
  // The COLLECTION window this hunt was launched with, when the analyst scoped it. Forensically load-
  // bearing: it tells a later reader that silence outside these bounds is a collection boundary, not an
  // absence of activity. `end` is absent for a relative preset (the hunt keeps collecting forward).
  timeScope?: {
    start: string; // ISO
    end?: string; // ISO
    scopedArtifacts: number; // how many artifacts actually received the window
    totalArtifacts: number; // how many were launched
    // WHICH artifacts took the window (#1604). A job written before this field existed records only
    // the count, so a reader cannot tell which of its artifacts were bounded.
    scopedArtifactNames?: string[];
    // true = the server reported no parameter metadata for this bundle's artifacts (the catalog fetch
    // failed or came back empty), so the bounded/unbounded split above could NOT be verified — it may
    // understate what actually got scoped. Distinguishes "this bundle genuinely has no date-parameterized
    // artifacts" (degraded: false, benign) from "we don't actually know" (degraded: true, a real gap).
    degraded: boolean;
  };
  error?: string;
  // #2889: an "imported" collect whose settle, import record or Undo entry failed. Stored raw, like
  // `error` (the card escapes it); a later collect that settles cleanly clears it.
  settleWarning?: string;
  // Set when the analyst cancelled the hunt (status "cancelled"). The companion never collects it again.
  cancelled?: VeloHuntCancel;
  // Set at collect time when Velociraptor reported this hunt terminal (STOPPED/ARCHIVED) well before
  // its own scheduled expiry — a strong signal an analyst stopped or deleted it in Velociraptor rather
  // than it running to natural completion (see isHuntStoppedEarly). Lets the UI say so instead of the
  // generic "no new results collected yet — collect again later", which is misleading for a hunt that
  // will never produce anything again.
  stoppedEarly?: boolean;
  // The hunt's client coverage, read from Velociraptor's hunt stats at the last collect (#1612). An
  // empty result speaks only for the clients that ran the hunt, so it settles an evidence class only
  // when scheduled > 0 and every scheduled client finished without error. Absent on a job collected
  // before this was recorded, or when the stats read failed: coverage unknown, and nothing settles.
  clientCounts?: HuntClientCounts;
  // The clients whose hunt flow finished without error, read from hunt_flows() at the last collect
  // (#1625). A client that never checked in is never scheduled, so the counts above cannot see it: an
  // empty result settles an evidence class only for the hosts listed here. Absent on a job collected
  // before this was recorded, or when the read failed: coverage unknown, and nothing settles.
  reachedClients?: HuntReachedClient[];
  importedAt?: string; // ISO — when results were collected + imported
  importFile?: string; // stored evidence filename
  addedEvents?: number;
  addedIocs?: number;
  // Per-artifact collection accounting from the last collect, so "N artifacts, +X events" doesn't read
  // as "only one artifact collected" when the rest simply had nothing to report vs. actually failed.
  skippedArtifacts?: SkippedArtifact[]; // not imported: fetch FAILED, or marked downloaded-only (#2835)
  emptyArtifacts?: string[]; // fetched cleanly, zero rows — nothing to report, not an error
  truncatedArtifacts?: TruncatedArtifact[]; // fetched PARTIALLY — the read hit the row cap, findings missing
  unreadArtifacts?: UnreadArtifact[]; // named sources NOT read — the source list lookup failed (#1635)
  superCappedArtifacts?: SuperCappedArtifact[]; // super-only: the shared super-timeline cap cut these (#1982)
  // The five lists above are an EARLIER collect's: the last collect failed before it wrote its own
  // (#2842, see failedCollect). Cleared by the next collect that gets as far as its own lists.
  earlierCoverage?: true;
  // "external" (#2690): the run's collected files stay in Velociraptor. Every collect, retry and
  // re-import of this hunt skips the upload-content read entirely; only a manifest is kept.
  uploadPolicy?: "external";
  aiAgentRunId?: string; // the AI Agent Forensics run this hunt carries (aiAgentRunStore.ts)
  aiAgentEndpointCount?: number; // endpoints added to that run's paused hunt: the collect waits for each (#2907)
  sensitive?: boolean; // the run may have copied credential files into Velociraptor's file store (§14.3)
  upstream?: HuntUpstreamRecord; // a bundle whose artifacts come from a repository (LTH Linux)
  targetNotes?: string[]; // where the hunt goes, when Velociraptor could not target it as asked (#3387)
}

/**
 * A super-only artifact the hunt's shared DFIR_SUPERTIMELINE_MAX cut (#1982): `kept` of its `total`
 * MAPPED EVENTS were offered to the super-timeline (a row can map to several events); the rest are
 * stored as evidence only, NOT in the archive to search.
 */
export interface SuperCappedArtifact {
  name: string;
  kept: number; // mapped events offered to the super-timeline
  total: number; // mapped events the artifact produced
  rows: number; // source rows the artifact returned
  cap: number; // the hunt's DFIR_SUPERTIMELINE_MAX
}

/**
 * A hunt job as the DASHBOARD receives it: the persisted record plus one thing the record cannot say.
 *
 * `collectActive` is the answer to "is a collect actually running for this hunt RIGHT NOW", and it
 * comes from the live in-flight map in composition/veloHunts.ts, never from the file. A persisted
 * status of "collecting" only means some process once started one; a server that died mid-collect
 * leaves it set forever, so reading the file as proof of activity makes the card assert work that
 * stopped hours ago. Present on EVERY job (#1662): a re-collect of an "imported" hunt still says
 * "imported" before its first write and after its last one, so only this flag tells a caller polling
 * after "Collect now" that the collect has not finished. `imported` + `false` means it has.
 */
export interface VeloHuntJobView extends VeloHuntJob {
  collectActive: boolean;
}

/**
 * An artifact whose read hit the collection row cap. The third collect outcome beside skipped (the
 * fetch failed) and empty (nothing to report), and the one that used to be invisible: the read
 * succeeded, its rows imported, and nothing told the analyst the artifact had more to say.
 *
 * THOR is why this exists. Its log opens with ~1000 lines of module init and per-file progress and
 * only then reports what it found, so the old 1000-row dashboard cap ended a real scan mid-run — the
 * 40 warnings it had counted never left the server, and the collect reported success.
 */
export interface TruncatedArtifact {
  name: string;
  kept: number; // rows imported
  total: number; // rows the read returned before the cap (kept + 1 once the cap bit)
  // The time span of the kept rows (#1950). The cap keeps the FIRST rows in read order, not the
  // incident window, so anything outside this span was never collected. Absent on older jobs.
  earliest?: string;
  latest?: string;
  // The incident window a cut-short read was re-read inside (#1969). Absent = the plain read was kept.
  windowStart?: string;
  windowEnd?: string;
  windowFull?: boolean; // true = every row inside the window fit under the cap
  // #1983: with no window known, the cut-short read was re-read newest-first by the artifact's own
  // time. The kept span then comes from that sort key. Absent = rows in read order (or the window).
  order?: "newest";
  orderPartial?: boolean; // true = named sources were never read, so only the rows read were sorted
  // #1992: why a cut-short read was NOT re-read (window or newest-first). One capped line; a server
  // error string can ride in it, so it is cleaned on write and again on load. Absent = no decline.
  rereadDeclined?: string;
}

/** The time a newest-first re-read sorts on, and what one row is called, per artifact (#1983). */
const NEWEST_ORDER_WORDS: Readonly<Record<string, { unit: string; by: string }>> = {
  "Windows.NTFS.MFT": { unit: "rows", by: "file creation time ($FN, else $SI)" },
  "Windows.Forensics.Usn": { unit: "records", by: "change time" },
  "Windows.EventLogs.Evtx": { unit: "events", by: "event time" },
};

/** "newest N <unit> by <time>" for a newest-first read, plus the caveats a reader must see (#1983). */
export function newestKeptNote(t: TruncatedArtifact): { kept: string; caveat: string } {
  const w = NEWEST_ORDER_WORDS[t.name] ?? { unit: "rows", by: "the artifact's own time" };
  const caveats = ["newest across all hosts; some hosts may have no rows kept", "undated rows sorted last"];
  if (t.orderPartial) caveats.push("named sources were not read, so only the rows read were sorted");
  return { kept: `newest ${t.kept} ${w.unit} by ${w.by}`, caveat: caveats.join("; ") };
}

/** Which rows a cut-short read kept, in words (#1969): the incident window, the newest rows (#1983),
 *  or the first rows in read order. */
export function keptRowsNote(t: TruncatedArtifact): string {
  if (t.order === "newest") {
    const n = newestKeptNote(t);
    return `${n.kept} kept (${n.caveat})`;
  }
  if (!t.windowStart && !t.windowEnd) return `first ${t.kept} rows kept`;
  const win = `the incident window ${t.windowStart ?? "the beginning"} to ${t.windowEnd ?? "now"}`;
  return t.windowFull ? `all ${t.kept} rows inside ${win} kept` : `first ${t.kept} rows inside ${win} kept`;
}

/**
 * An artifact whose source list could not be looked up at collect time (#1635): the catalog read
 * failed, or the catalog did not list it. Only its bare-name read ran, so any rows it keeps under
 * named sources were never read. With `rows: 0` it is NOT empty — TaskScheduler keeps every row under
 * /Analysis, so its bare read is empty whether or not the host has tasks. It never settles a class.
 */
export interface UnreadArtifact {
  name: string;
  rows: number; // rows the bare-name read imported
}

/**
 * The operator-facing warnings for one collect: the artifacts that FAILED to fetch, and the ones that
 * fetched only PARTIALLY. Both name the knob that lifts them, and the truncation half is the one worth
 * having — a failed fetch is loud, a truncated one looks exactly like a clean success.
 */
export function collectWarnings(
  huntId: string,
  skipped: readonly SkippedArtifact[],
  cut: readonly TruncatedArtifact[],
  unread: readonly UnreadArtifact[] = [],
  timeScoped = false, // the hunt ran with a launch time scope, so "add a time scope" is no advice
): string[] {
  const out: string[] = [];
  if (skipped.length)
    out.push(
      `[velociraptor] hunt ${huntId}: skipped ${skipped.length} artifact(s) — ` +
        `${skipped.map((s) => `${s.name} (${s.error})`).join("; ")} — raise ` +
        `DFIR_VELOCIRAPTOR_COLLECT_MAX_OUTPUT / DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS if these are oversized`,
    );
  if (cut.length)
    out.push(
      `[velociraptor] hunt ${huntId}: ${cut.length} artifact(s) hit the collection row cap — ` +
        `${cut.map((t) => `${t.name} (${keptRowsNote(t)}${t.earliest ? `, ${t.earliest} to ${t.latest}` : ""})`).join("; ")}. ` +
        `The other rows were NOT COLLECTED, so findings BEYOND the cap were never read; ` +
        (timeScoped
          ? "raise DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS and collect again."
          : "collect again with a time scope set to the incident window, or raise " +
            "DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS and collect again."),
    );
  if (unread.length)
    out.push(
      `[velociraptor] hunt ${huntId}: ${unread.length} artifact(s) not fully read — the artifact ` +
        `catalog did not give their source list, so rows under named sources were never read: ` +
        `${unread.map((u) => u.name).join("; ")}. Collect again once the server answers.`,
    );
  return out;
}

/**
 * Does this hunt's results route into the super-timeline ONLY, never the forensic timeline?
 *
 * Read from the JOB, because a bundle stays editable while its hunt is still running. The flag used
 * to be read back off the bundle store at collect time, so any mid-flight change to the bundle —
 * an edit that did not re-send superTimelineOnly, or deleting a custom bundle outright — silently
 * re-routed the collect and dumped raw MFT/USN/Prefetch rows into the forensic timeline and the IOC
 * list, which is the exact flood the flag exists to prevent.
 *
 * `bundleFlag` is the fallback for jobs launched before the job carried the field: without it, an
 * in-flight super-only hunt would flood on the first collect after an upgrade.
 */
export function superOnlyHunt(job: VeloHuntJob, bundleFlag: boolean | undefined): boolean {
  return (job.superTimelineOnly ?? bundleFlag) === true;
}

// Cap retained jobs per case (newest first) so the side file stays small — old terminal jobs drop off.
const MAX_JOBS = 12;

// Serializes a case's list->modify->save section on the hunt-job file (follow-up to #682). Two
// hunts launched together both read the same list and the second save drops the first, so a hunt
// that IS running on the fleet has no record here — the analyst cannot see or collect it.
const veloHuntLock = new StateLock();

export class VeloHuntStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "velo-hunt.json");
  }

  // All tracked bundle hunts for the case, newest first. Back-compat: an older single-object file
  // (one job per case) is read as a one-element list.
  async list(caseId: string): Promise<VeloHuntJob[]> {
    try {
      const parsed = JSON.parse(await readFile(this.path(caseId), "utf8")) as unknown;
      if (Array.isArray(parsed)) return parsed as VeloHuntJob[];
      if (parsed && typeof parsed === "object" && typeof (parsed as VeloHuntJob).huntId === "string")
        return [parsed as VeloHuntJob];
      return [];
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  async get(caseId: string, huntId: string): Promise<VeloHuntJob | null> {
    return (await this.list(caseId)).find((j) => j.huntId === huntId) ?? null;
  }

  // Add a new job (prepended) or update an existing one IN PLACE (matched by huntId), capping history.
  upsert(caseId: string, job: VeloHuntJob): Promise<VeloHuntJob> {
    return veloHuntLock.runExclusive(caseId, async () => {
      const jobs = await this.list(caseId);
      const idx = jobs.findIndex((j) => j.huntId === job.huntId);
      const next = idx >= 0 ? jobs.map((j, i) => (i === idx ? job : j)) : [job, ...jobs].slice(0, MAX_JOBS);
      await replaceStateFile(
        this.path(caseId),
        JSON.stringify(next, null, 2),
        (v) => Array.isArray(v) || (isPlainObject(v) && typeof v.huntId === "string"),
      );
      return job;
    });
  }

  /**
   * Read-modify-write ONE row under the case lock (#2403). `fn` gets the row as stored NOW and returns
   * the row to write, or null to leave the file untouched. Never creates a row: a row deleted while
   * the caller was waiting on the network stays deleted. Resolves to the stored row (null if absent).
   */
  update(
    caseId: string,
    huntId: string,
    fn: (current: VeloHuntJob) => VeloHuntJob | null,
  ): Promise<VeloHuntJob | null> {
    return veloHuntLock.runExclusive(caseId, async () => {
      const jobs = await this.list(caseId);
      const idx = jobs.findIndex((x) => x.huntId === huntId);
      if (idx < 0) return null;
      const next = fn(jobs[idx]);
      if (!next) return jobs[idx];
      const written = { ...next, huntId };
      await replaceStateFile(
        this.path(caseId),
        JSON.stringify(
          jobs.map((x, i) => (i === idx ? written : x)),
          null,
          2,
        ),
        (v) => Array.isArray(v) || (isPlainObject(v) && typeof v.huntId === "string"),
      );
      return written;
    });
  }

  // Forget every tracked hunt of the case (its server set changed, so the ids mean nothing to the
  // new server). Returns how many were removed.
  clear(caseId: string): Promise<number> {
    return veloHuntLock.runExclusive(caseId, async () => {
      const count = (await this.list(caseId)).length;
      await rm(this.path(caseId), { force: true });
      return count;
    });
  }
}
