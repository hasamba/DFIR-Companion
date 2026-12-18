import { readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import { randomUUID, createHash } from "node:crypto";
import { atomicWrite } from "../storage/atomicWrite.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { Finding, IOC, ForensicEvent } from "../analysis/stateTypes.js";
import type { Uncertainty } from "../analysis/stateTypes.js";
import { StateLock } from "../analysis/stateLock.js";
import { withoutGradePending } from "../analysis/gradeMark.js";
import { authenticatedActorFields } from "../auth/identityContext.js";
import type { ReportMeta } from "./reportMeta.js";
import type { ReportTemplate } from "./reportTemplate.js";
import { reportMetaHash } from "./reportTextDiff.js";
import {
  ReportReleaseStore,
  type ReportReleaseInput,
  type ReportReleaseIntegrity,
  type ReportReleaseRecord,
  type ReportReleaseSummary,
} from "./reportReleaseStore.js";
import { ReportWorkflowStore } from "./reportWorkflowStore.js";
import type { ReportActor, ReportAnnotationInput, ReportWorkflow } from "./reportWorkflowTypes.js";

// Report versioning (#77): every `writeAll()` (report generation) snapshots the rendered markdown +
// the human-authored report-meta + the diff-relevant slice of state (findings/IOCs/forensic timeline)
// into a side file under state/report-versions/, so an analyst can see what changed between two
// generated reports (reusing findingsDiff/iocsDiff/timelineDiff) and roll back to a prior version's
// editable meta. Like HuntOutcomeStore, a side file NOT part of InvestigationState — re-synthesis
// never touches it. Writes go through atomicWrite (Dropbox/OneDrive-safe temp-rename).
//
// Two files per case: a lightweight `index.json` (summaries, read for listing) and one `<id>.json`
// per version (the heavier markdown + meta + diff state, read only on demand for a diff or restore).
// This mirrors the report itself (which is regenerable) rather than InvestigationState: the version
// store is an audit trail, not a source of truth, so a corrupt/missing entry degrades to "fewer
// versions available" rather than breaking anything.

export interface ReportVersionDiffState {
  findings: Finding[];
  iocs: IOC[];
  forensicTimeline: ForensicEvent[];
  uncertainties?: Uncertainty[];
}

export interface ReportVersionSummary {
  id: string;
  createdAt: string; // ISO timestamp
  version: string; // auto-numbered "v1", "v2", ... (display label)
  manualVersion: string; // the human-authored revisions[] latest entry's version string, if any ("" if none)
  contentHash: string; // sha256 of the rendered markdown — lets snapshot() dedupe unchanged regenerations
  /** sha256 of the normalized report-meta (#1779). Absent on summaries written before it existed. */
  metaHash?: string;
  findingsCount: number;
  iocsCount: number;
  eventsCount: number;
  /** Exact analysis/import/enrichment/report runs this released snapshot was derived from (#377). */
  analysisRunIds?: string[];
  createdBy?: ReportActor;
}

export interface ReportVersionRecord extends ReportVersionSummary {
  markdown: string;
  meta: ReportMeta;
  state: ReportVersionDiffState;
  template?: ReportTemplate;
}

// Cap the number of retained versions per case (oldest pruned first) so state/report-versions/ can't
// grow unbounded on a long-running case that regenerates the report often. Override via env.
const DEFAULT_MAX_VERSIONS = 50;

function maxVersions(): number {
  const n = Number(process.env.DFIR_REPORT_VERSION_MAX);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : DEFAULT_MAX_VERSIONS;
}

// Version ids are generated internally as `${iso-timestamp}-${uuid8}` (see snapshot()), so they only
// ever contain [A-Za-z0-9-]. The diff/restore routes accept the id straight from user-controlled
// query/path params, so anything outside this shape (a path separator, `..`, a null byte) must be
// rejected before it reaches join()/readFile — otherwise `from=../../../../etc/hostname` would escape
// the report-versions directory and read an arbitrary .json off disk (path traversal).
// Capped at 128 (generated ids are ~33 chars) so an over-long id is "not found", not ENAMETOOLONG (#3794).
const VALID_VERSION_ID = /^[A-Za-z0-9_-]{1,128}$/;

function isValidVersionId(id: string): boolean {
  return VALID_VERSION_ID.test(id);
}

// The next auto-numbered display label. Derived from the newest retained summary's own label rather
// than from the list length: once the history hits the retention cap (maxVersions) the list stops
// growing, so `v${list.length + 1}` would hand out the SAME label to every subsequent version (with a
// cap of 2 you get v3, v3, v3…). Counting up from the newest label keeps them monotonic and unique.
function nextVersionLabel(existing: readonly ReportVersionSummary[]): string {
  const latest = existing[0];
  const n = latest ? /^v(\d+)$/.exec(latest.version)?.[1] : undefined;
  return `v${n ? Number(n) + 1 : existing.length + 1}`;
}

// The internal grade mark (analysis/gradeMark.ts) never leaves the server (#2934). A version
// snapshotted on a development build between #2891 and #2909 can hold rows still carrying it, and a
// release froze such a version verbatim. Reads strip it here. A version's `state` is not hashed
// (contentHash covers the markdown, metaHash the meta), so a stripped version is still that version,
// and a release frozen from it NOW freezes a clean snapshot.
function versionWithoutMark(version: ReportVersionRecord): ReportVersionRecord {
  // The file is parsed unchecked, so a damaged or hand-edited one may lack the rows: leave it as read.
  const rows = (version.state as Partial<ReportVersionDiffState> | undefined)?.forensicTimeline;
  const marked = (e: unknown): boolean => !!e && typeof e === "object" && "gradePending" in e;
  if (!Array.isArray(rows) || !rows.some(marked)) return version;
  const forensicTimeline = rows.map((e) => (marked(e) ? withoutGradePending(e) : e));
  return { ...version, state: { ...version.state, forensicTimeline } };
}

// A served release is a PROJECTION of the stored record without the mark. Its `manifestHash` names the
// STORED record — the one ReportReleaseStore.verify() re-hashes from disk — so for a release frozen with
// the mark, the served body does not re-hash to it. The stored file and the hash chain are never
// rewritten: they are the frozen evidence.
function releaseWithoutMark(release: ReportReleaseRecord): ReportReleaseRecord {
  const snapshot = versionWithoutMark(release.snapshot);
  return snapshot === release.snapshot ? release : { ...release, snapshot };
}

export class ReportVersionStore {
  private readonly workflows: ReportWorkflowStore;
  private readonly releases: ReportReleaseStore;
  // Serializes this case's index read -> record write -> index write section (#682). Two
  // regenerations landing together both read the same index, both hand out the SAME "vN" label from
  // nextVersionLabel(), and the second saveIndex() drops the first version's summary — its record
  // file is then orphaned on disk and invisible to diff/restore, which is an audit-trail hole.
  // PRIVATE and keyed by case id. The release and workflow stores carry their own locks already, and
  // nothing under this one re-enters them, so the three can never deadlock.
  private readonly lock = new StateLock();

  constructor(private readonly cases: CaseStore) {
    this.workflows = new ReportWorkflowStore(cases);
    this.releases = new ReportReleaseStore(cases);
  }

  private dir(caseId: string): string {
    return join(this.cases.stateDir(caseId), "report-versions");
  }

  private indexPath(caseId: string): string {
    return join(this.dir(caseId), "index.json");
  }

  private recordPath(caseId: string, id: string): string {
    // Defence in depth — snapshot() only ever passes a freshly generated id, but never build a path
    // from an id that could contain traversal sequences.
    if (!isValidVersionId(id)) throw new Error(`invalid report version id: ${id}`);
    return join(this.dir(caseId), `${id}.json`);
  }

  // The case's version summaries, newest first. [] when absent or malformed — a corrupt index must
  // never break report generation or the dashboard.
  async list(caseId: string): Promise<ReportVersionSummary[]> {
    try {
      const parsed = JSON.parse(await readFile(this.indexPath(caseId), "utf8")) as unknown;
      return Array.isArray(parsed) ? (parsed as ReportVersionSummary[]) : [];
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      if (err instanceof SyntaxError) return [];
      throw err;
    }
  }

  private async saveIndex(caseId: string, summaries: readonly ReportVersionSummary[]): Promise<void> {
    await atomicWrite(this.indexPath(caseId), JSON.stringify(summaries, null, 2));
  }

  // The full snapshot (markdown + meta + diff state) for one version id, or null if it doesn't exist
  // (already pruned, or never existed).
  async get(caseId: string, id: string): Promise<ReportVersionRecord | null> {
    // The diff/restore routes pass this id straight from user input. A malformed id can't correspond
    // to a real version, so treat it as "not found" (404) rather than risk a traversal in recordPath.
    if (!isValidVersionId(id)) return null;
    try {
      return versionWithoutMark(
        JSON.parse(await readFile(this.recordPath(caseId, id), "utf8")) as ReportVersionRecord,
      );
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      if (err instanceof SyntaxError) return null;
      throw err;
    }
  }

  async workflow(caseId: string, versionId: string): Promise<ReportWorkflow | null> {
    const version = await this.get(caseId, versionId);
    if (!version) return null;
    return this.workflows.load(caseId, versionId, version.createdBy);
  }

  async submitForReview(
    caseId: string,
    versionId: string,
    actor: ReportActor,
    reviewer: ReportActor,
  ): Promise<ReportWorkflow> {
    if (!(await this.get(caseId, versionId))) throw new Error("report version not found");
    return this.workflows.submit(caseId, versionId, actor, reviewer);
  }

  async addReviewAnnotation(
    caseId: string,
    versionId: string,
    actor: ReportActor,
    input: ReportAnnotationInput,
  ): Promise<ReportWorkflow> {
    const version = await this.get(caseId, versionId);
    if (!version) throw new Error("report version not found");
    const validTarget =
      input.targetType === "evidence"
        ? version.state.forensicTimeline.some((event) => event.id === input.targetId)
        : version.state.findings.some((finding) => finding.id === input.targetId);
    if (!validTarget) throw new Error(`${input.targetType} target not found in this report version`);
    return this.workflows.addAnnotation(caseId, versionId, actor, input);
  }

  // Resolve a reviewer note. Who may do it depends on the snapshot's author, which the workflow store
  // does not hold, so it is passed in here (#2405).
  async resolveReviewAnnotation(
    caseId: string,
    versionId: string,
    annotationId: string,
    actor: ReportActor,
    resolution: string,
  ): Promise<ReportWorkflow> {
    const version = await this.get(caseId, versionId);
    if (!version) throw new Error("report version not found");
    return this.workflows.resolveAnnotation(
      caseId,
      versionId,
      annotationId,
      actor,
      resolution,
      version.createdBy,
    );
  }

  // Review decisions refuse a version that does not exist — never created, or pruned while its
  // workflow file stayed behind — so no approval or audit entry is recorded for it (#3780).
  async requestReportChanges(
    caseId: string,
    versionId: string,
    actor: ReportActor,
    reason: string,
  ): Promise<ReportWorkflow> {
    if (!(await this.get(caseId, versionId))) throw new Error("report version not found");
    return this.workflows.requestChanges(caseId, versionId, actor, reason);
  }

  async approve(
    caseId: string,
    versionId: string,
    actor: ReportActor,
    note: string,
  ): Promise<ReportWorkflow> {
    if (!(await this.get(caseId, versionId))) throw new Error("report version not found");
    return this.workflows.approve(caseId, versionId, actor, note);
  }

  async selfApprove(
    caseId: string,
    versionId: string,
    actor: ReportActor,
    note: string,
  ): Promise<ReportWorkflow> {
    if (!(await this.get(caseId, versionId))) throw new Error("report version not found");
    return this.workflows.selfApprove(caseId, versionId, actor, note);
  }

  // Release a version. The release record (release store) and the workflow's "released" mark
  // (workflow store) are two separate writes, so the whole read -> create -> mark sequence runs under
  // this case's version lock (#2405): it serializes concurrent releases AND keeps snapshot() from
  // pruning the version mid-release. The release store still refuses a second release of a version.
  //
  // If an earlier release was interrupted after its record reached the release index but before the
  // workflow was marked (a crash, a failed write), the workflow is stuck at "approved" and every retry
  // would fail with "already released". A retry now COMPLETES that release — marks the workflow with
  // the existing record — after checking the ledger is intact, instead of stranding it. Instance-local
  // lock: this guards one server process, which is how the Companion runs.
  release(
    caseId: string,
    versionId: string,
    input: Omit<ReportReleaseInput, "version" | "workflow">,
  ): Promise<ReportReleaseRecord> {
    return this.lock.runExclusive(caseId, async () => {
      const version = await this.get(caseId, versionId);
      if (!version) throw new Error("report version not found");
      const workflow = await this.workflows.load(caseId, versionId, version.createdBy);
      const prior = (await this.releases.list(caseId)).find((r) => r.reportVersionId === versionId);
      if (prior && workflow.status === "approved") {
        const record = await this.interruptedRelease(caseId, versionId, prior.id);
        await this.workflows.markReleased(caseId, versionId, input.actor, record.id);
        return releaseWithoutMark(record);
      }
      if (prior) throw new Error("this report version is already released");
      const release = await this.releases.create(caseId, { ...input, version, workflow });
      await this.workflows.markReleased(caseId, versionId, input.actor, release.id);
      return releaseWithoutMark(release);
    });
  }

  // The indexed release record an interrupted release left behind, verified before anything relies
  // on it: the record must exist, belong to this case and version, and the whole release ledger
  // (manifest hashes, chain, index, head) must verify. A ledger that does not verify is refused, not
  // papered over by marking the workflow released.
  private async interruptedRelease(
    caseId: string,
    versionId: string,
    releaseId: string,
  ): Promise<ReportReleaseRecord> {
    const refuse = (why: string): Error =>
      new Error(`release ledger integrity failed (${why}); cannot complete the interrupted release`);
    const record = await this.releases.get(caseId, releaseId).catch(() => null);
    if (!record) throw refuse(`release record ${releaseId} is missing or unreadable`);
    if (record.caseId !== caseId || record.reportVersionId !== versionId) {
      throw refuse(`release record ${releaseId} does not belong to this report version`);
    }
    const integrity = await this.releases.verify(caseId);
    if (!integrity.ok) throw refuse(integrity.problems.join("; "));
    return record;
  }

  listReleases(caseId: string): Promise<ReportReleaseSummary[]> {
    return this.releases.list(caseId);
  }

  async getRelease(caseId: string, releaseId: string): Promise<ReportReleaseRecord | null> {
    const release = await this.releases.get(caseId, releaseId);
    return release ? releaseWithoutMark(release) : null;
  }

  verifyReleases(caseId: string): Promise<ReportReleaseIntegrity> {
    return this.releases.verify(caseId);
  }

  // Persist a version snapshot after a report regeneration. Skips writing a new version (returns the
  // existing latest summary instead) when the rendered markdown AND the report-meta are identical to
  // the most recent version — a re-generation with nothing changed shouldn't grow the history. A
  // meta-only change (same markdown) still mints a version (#1779); a legacy summary with no metaHash
  // counts as different once. Best-effort: callers
  // (ReportWriter.writeAll) should swallow errors from this so a version-store failure never breaks
  // report generation itself.
  snapshot(
    caseId: string,
    input: {
      markdown: string;
      meta: ReportMeta;
      state: ReportVersionDiffState;
      analysisRunIds?: string[];
      template?: ReportTemplate;
    },
  ): Promise<ReportVersionSummary> {
    return this.lock.runExclusive(caseId, async () => {
      const contentHash = createHash("sha256").update(input.markdown).digest("hex");
      const metaHash = reportMetaHash(input.meta);
      const existing = await this.list(caseId);
      const latest = existing[0];
      const analysisRunIds = input.analysisRunIds ?? [];
      if (
        latest &&
        latest.contentHash === contentHash &&
        latest.metaHash === metaHash &&
        JSON.stringify(latest.analysisRunIds ?? []) === JSON.stringify(analysisRunIds)
      )
        return latest;

      const createdAt = new Date().toISOString();
      const id = `${createdAt.replace(/[:.]/g, "-")}-${randomUUID().slice(0, 8)}`;
      const manualVersion = input.meta.revisions.length
        ? input.meta.revisions[input.meta.revisions.length - 1].version
        : "";
      const summary: ReportVersionSummary = {
        id,
        createdAt,
        version: nextVersionLabel(existing),
        manualVersion,
        contentHash,
        metaHash,
        findingsCount: input.state.findings.length,
        iocsCount: input.state.iocs.length,
        eventsCount: input.state.forensicTimeline.length,
        analysisRunIds,
        createdBy: (() => {
          const authenticated = authenticatedActorFields();
          return authenticated
            ? {
                id: authenticated.actorId,
                displayName: authenticated.actorDisplayName,
                kind: authenticated.actorKind,
              }
            : { id: "solo", displayName: "Solo investigator", kind: "solo" };
        })(),
      };
      const record: ReportVersionRecord = {
        ...summary,
        markdown: input.markdown,
        meta: input.meta,
        state: input.state,
        ...(input.template ? { template: input.template } : {}),
      };

      await this.cases.mkdirInCase(this.dir(caseId));
      await atomicWrite(this.recordPath(caseId, id), JSON.stringify(record));
      const updated = [summary, ...existing];
      const cap = maxVersions();
      const protectedIds = new Set(
        (await this.releases.list(caseId)).map((release) => release.reportVersionId),
      );
      const retainedWorking = new Set(
        updated
          .filter((item) => !protectedIds.has(item.id))
          .slice(0, cap)
          .map((item) => item.id),
      );
      const kept = updated.filter((item) => protectedIds.has(item.id) || retainedWorking.has(item.id));
      const pruned = updated.filter((item) => !kept.includes(item));
      await this.saveIndex(caseId, kept);
      await Promise.all(pruned.map((p) => unlink(this.recordPath(caseId, p.id)).catch(() => {})));
      await Promise.all(pruned.map((p) => this.workflows.remove(caseId, p.id).catch(() => {})));
      return summary;
    });
  }
}
